// The toolbar button's page. `inPage` comes from fill.js, loaded before this.
const api = globalThis.browser ?? globalThis.chrome
const $ = (id) => document.getElementById(id)

let tab
let url

async function run(action, first, second) {
  const [result] = await api.scripting.executeScript({ target: { tabId: tab.id }, func: inPage, args: [action, url.origin, first ?? '', second ?? ''] })
  return result.result
}

const say = (text) => ($('status').textContent = text)
const request = (body) => api.runtime.sendMessage({ type: 'ask', request: body })

function button(label, onClick, primary) {
  const b = document.createElement('button')
  b.type = 'button'
  b.textContent = label
  if (primary) b.className = 'primary'
  b.addEventListener('click', () => onClick().catch((e) => say(String(e.message ?? e))))
  return b
}

function filled(result) {
  say(result.moved ? 'Not filled: the page changed, or its site marks it as untrusted.' : result.done ? 'Filled in.' : 'No matching field on this page.')
}

async function connect() {
  const { pairing } = await api.storage.local.get('pairing')
  $('logins').replaceChildren()
  if (pairing?.code) {
    say('Check that Simple Vault shows this code, then press Allow there:')
    const code = document.createElement('code')
    code.className = 'code'
    code.textContent = pairing.code
    $('actions').replaceChildren(code, button('Start again', () => start(true)))
    return
  }
  say(pairing?.failed ?? 'This browser is not connected to Simple Vault yet.')
  $('actions').replaceChildren(button('Connect', () => start(true), true))
}

async function start(pairNow) {
  if (pairNow) {
    // Brave hides from the user agent and from service workers, so only a page can say it is Brave.
    await api.runtime.sendMessage({ type: 'pair', brave: !!(await navigator.brave?.isBrave?.()) })
    await new Promise((r) => setTimeout(r, 100))
  }
  const { token } = await api.storage.local.get('token')
  if (token) return show()
  return connect()
}

async function show() {
  const found = await request({ type: 'matches', url: url.href })
  if (found.error === 'unpaired') return connect()
  $('actions').replaceChildren()
  $('logins').replaceChildren()
  if (found.error) return say(found.message)
  $('warning').hidden = !found.warning
  $('warning').textContent = found.warning ?? ''
  if (!found.vaults.length) return say(found.busy ? 'Simple Vault is busy. Try again shortly.' : 'Unlock a vault in Simple Vault.')
  say(found.logins.length ? '' : 'No login saved for this site.')

  for (const login of found.logins) {
    const li = document.createElement('li')
    const text = document.createElement('div')
    text.textContent = login.title
    const detail = document.createElement('small')
    detail.textContent = [login.username, login.exact ? '' : `saved for ${login.host}`].filter(Boolean).join(' · ')
    text.append(detail)
    li.append(text)
    const about = { url: url.href, vault: login.vault, id: login.id }
    if (login.code)
      li.append(
        button('Code', async () => {
          const answer = await request({ type: 'code', ...about })
          if (answer.error) return say(answer.message)
          filled(await run('code', answer.code))
        }),
      )
    if (login.password)
      li.append(
        button(
          'Fill',
          async () => {
            const answer = await request({ type: 'fill', ...about })
            if (answer.error) return say(answer.message)
            filled(await run('login', answer.username, answer.password))
          },
          true,
        ),
      )
    $('logins').append(li)
  }

  $('actions').append(
    button('Save the login on this page…', () => offerSave(found)),
    button('Fill a new password', async () => {
      const answer = await request({ type: 'generate' })
      if (answer.error) return say(answer.message)
      const result = await run('new', answer.password)
      filled(result)
      if (result.done) say('New password filled in. Press “Save the login on this page” before leaving it.')
    }),
  )
}

async function offerSave(found) {
  const form = await run('read')
  if (!form.done) return say('Type the password into the page first, then save.')
  const same = found.logins.find((l) => l.username === form.username || (!form.username && found.logins.length === 1))
  const vault = document.createElement('select')
  vault.setAttribute('aria-label', 'Vault')
  for (const v of found.vaults) vault.append(new Option(v.name, v.id))
  vault.hidden = !!same || found.vaults.length < 2
  say(same ? `Replace the password of “${same.title}”? The old one stays in its history.` : `Save a new login for ${url.host}${form.username ? ` (${form.username})` : ''}?`)
  const confirm = button(
    same ? 'Update password' : 'Save login',
    async () => {
      const answer = await request({ type: 'save', url: url.href, vault: same?.vault ?? vault.value, username: form.username, password: form.password, id: same?.id ?? null })
      if (answer.error) return say(answer.message)
      await show()
      say('Saved in Simple Vault.')
    },
    true,
  )
  $('logins').replaceChildren()
  $('actions').replaceChildren(vault, confirm, button('Cancel', show))
}

api.storage.onChanged.addListener((changes) => {
  if (changes.token?.newValue) void show()
  else if (changes.pairing) void connect()
})

void (async () => {
  // `?tab=` is for the browser test, which opens this page in a tab of its own.
  const wanted = Number(new URLSearchParams(location.search).get('tab'))
  tab = wanted ? await api.tabs.get(wanted) : (await api.tabs.query({ active: true, currentWindow: true }))[0]
  url = tab?.url ? new URL(tab.url) : null
  if (!url || !/^https?:$/.test(url.protocol)) return say('Simple Vault fills web pages only.')
  $('site').textContent = url.host
  await start(false)
})().catch((e) => say(String(e.message ?? e)))
