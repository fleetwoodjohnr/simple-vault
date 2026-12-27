// Talks to the Simple Vault app, for the popup and for the script in web pages (content.js).
// Pairing lives here because the popup closes as soon as you switch to the app to allow the
// connection.
const api = globalThis.browser ?? globalThis.chrome
const HOST = 'dev.simplevault.browser'
/** How long a login typed into a page waits to be offered for saving. */
const PENDING_MS = 120_000

/** One request to the app, one answer. */
function ask(request) {
  return new Promise((resolve) => {
    const port = api.runtime.connectNative(HOST)
    let answered = false
    port.onMessage.addListener((answer) => {
      answered = true
      port.disconnect()
      resolve(answer)
    })
    port.onDisconnect.addListener(() => {
      if (!answered) resolve({ error: 'no-host', message: 'Turn on browser integration in Simple Vault (Settings), then restart the browser.' })
    })
    port.postMessage(request)
  })
}

/** A request with this browser's token. */
async function app(request) {
  const { token } = await api.storage.local.get('token')
  const answer = await ask({ ...request, token: token ?? '' })
  if (answer.error === 'unpaired') await api.storage.local.remove('token')
  return answer
}

async function pair(brave) {
  const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1_000_000).padStart(6, '0')
  await api.storage.local.set({ pairing: { code } })
  const name = /Firefox\//.test(navigator.userAgent) ? 'Firefox' : /Edg\//.test(navigator.userAgent) ? 'Edge' : brave ? 'Brave' : 'Chrome or Chromium'
  const answer = await ask({ type: 'pair', name, code })
  if (answer.token) await api.storage.local.set({ token: answer.token, pairing: null })
  else await api.storage.local.set({ pairing: { failed: answer.message ?? 'The connection failed.' } })
}

// ---------- a login typed into a page, waiting to be saved ----------
// Kept in session storage: in memory only, and out of reach of the script in pages.

const key = (tab) => `pending:${tab}`

async function pending(tab) {
  const { [key(tab)]: login } = await api.storage.session.get(key(tab))
  if (!login || Date.now() - login.at < PENDING_MS) return login ?? null
  await drop(tab)
  return null
}

const drop = (tab) => api.storage.session.remove(key(tab))

/** Each tab's requests one at a time: the next page asks for a login while the last one's may
 * still be arriving, and must not remove it unseen. */
const turns = new Map()
function inTurn(tab, work) {
  const done = (turns.get(tab) ?? Promise.resolve()).then(work)
  turns.set(tab, done.catch(() => {}))
  return done
}

api.tabs.onRemoved.addListener((tab) => {
  turns.delete(tab)
  void drop(tab)
})

async function never(url) {
  const { never } = await api.storage.local.get('never')
  return (never ?? []).includes(new URL(url).origin)
}

/** What the script in a page may ask. `url` is the page's address, as the browser gives it. */
const page = {
  matches: (tab, url) => app({ type: 'matches', url }),
  fill: (tab, url, m) => app({ type: 'fill', url, vault: String(m.vault), id: String(m.id) }),
  unlock: () => app({ type: 'unlock' }),

  async capture(tab, url, m) {
    if (typeof m.password !== 'string' || !m.password) return {}
    await api.storage.session.set({ [key(tab)]: { url, username: String(m.username ?? '').slice(0, 1024), password: m.password.slice(0, 4096), at: Date.now() } })
    // The page signed in to may have asked before this arrived, or one that signs in without
    // loading another may take a while: prompt the tab's page now and then.
    for (const wait of [1000, 4000]) setTimeout(() => api.tabs.sendMessage(tab, { type: 'offer' }, { frameId: 0 }).catch(() => {}), wait)
    return {}
  },

  /** Whether to offer saving the login typed on the page before. Never answers with the password. */
  async offer(tab) {
    const login = await pending(tab)
    if (!login) return {}
    if (await never(login.url)) {
      await drop(tab)
      return {}
    }
    const known = await app({ type: 'known', url: login.url, username: login.username, password: login.password })
    if (known.error || known.status === 'same') {
      await drop(tab)
      return {}
    }
    if (known.status === 'update') await api.storage.session.set({ [key(tab)]: { ...login, vault: known.vault, id: known.id } })
    return { status: known.status, host: new URL(login.url).host, username: login.username, title: known.title ?? '', vaults: known.vaults ?? [] }
  },

  async commit(tab, url, m) {
    const login = await pending(tab)
    if (!login) return { error: 'gone', message: 'That login is no longer waiting to be saved.' }
    const answer = await app({ type: 'save', url: login.url, vault: login.vault ?? String(m.vault), username: login.username, password: login.password, id: login.id ?? null })
    if (!answer.error) await drop(tab)
    return answer
  },

  async dismiss(tab, url, m) {
    const login = await pending(tab)
    if (login && m.never) {
      const { never } = await api.storage.local.get('never')
      await api.storage.local.set({ never: [...new Set([...(never ?? []), new URL(login.url).origin])] })
    }
    await drop(tab)
    return {}
  },
}

/** The script in a web page: only in a page's top frame, and only what `page` allows. Not in a page
 * its site has sandboxed: that has the site's address, but its origin is not the site's. */
const fromPage = (sender) => !!sender.tab && sender.frameId === 0 && /^https?:/.test(sender.url ?? '') && sender.origin === new URL(sender.url).origin

function answerPage(message, sender) {
  const handler = Object.hasOwn(page, message?.type) && page[message.type]
  const tab = sender.tab.id
  return handler ? inTurn(tab, () => handler(tab, sender.url, message)) : Promise.resolve({ error: 'invalid', message: 'not a request' })
}

// The page's own line, kept open while it has a login field (see content.js).
api.runtime.onConnect.addListener((port) => {
  if (port.name !== 'page' || port.sender?.id !== api.runtime.id || !fromPage(port.sender)) return port.disconnect()
  port.onMessage.addListener((message) => void answerPage(message, port.sender).catch(() => {}))
})

api.runtime.onMessage.addListener((message, sender, reply) => {
  if (sender.id !== api.runtime.id) return
  if (!sender.url?.startsWith(api.runtime.getURL(''))) {
    if (!fromPage(sender)) return
    answerPage(message, sender).then(reply, (e) => reply({ error: 'failed', message: String(e.message ?? e) }))
    return true
  }
  if (message.type === 'pair') {
    void pair(message.brave === true)
    reply({})
    return
  }
  void app(message.request).then(reply)
  return true
})
