// Runs in the top frame of every web page, never in frames inside it. Under a login field it shows
// the logins saved for the page and fills the one you click; after you sign in, it offers to save
// a new or changed password. It holds no token and names no address: the background asks the
// app, with the address the browser gives for this page. What it shows sits in a closed shadow
// root and acts only on real clicks and key presses, not on events the page makes up.
// `inPage` comes from fill.js, loaded before this.
const api = globalThis.browser ?? globalThis.chrome

/** A question for the background. After the extension is reloaded, this copy can no longer ask. */
async function send(message) {
  try {
    return (await api.runtime.sendMessage(message)) ?? {}
  } catch {
    return { error: 'gone' }
  }
}

const CSS = `
:host { all: initial; }
.panel { position: fixed; z-index: 2147483647; box-sizing: border-box; color-scheme: light dark; background: Canvas; color: CanvasText;
  border: 1px solid color-mix(in srgb, CanvasText 25%, transparent); border-radius: 8px; box-shadow: 0 6px 24px rgb(0 0 0 / 0.25);
  font: 13px/1.35 system-ui, sans-serif; text-align: left; }
.box { padding: 4px; max-width: 360px; }
.card { top: 12px; right: 12px; width: 320px; padding: 12px; }
.row { display: block; width: 100%; padding: 6px 8px; border: 0; border-radius: 6px; background: none; color: inherit; font: inherit; text-align: left; cursor: pointer; }
.row:hover, .row:focus-visible { background: color-mix(in srgb, #0b8159 18%, transparent); outline: none; }
small { display: block; color: GrayText; overflow-wrap: anywhere; }
p { margin: 6px 0; overflow-wrap: anywhere; }
.warning { margin: 4px; padding: 8px; border: 2px solid #b91c1c; border-radius: 6px; font-weight: 600; }
.actions { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }
.actions button, select { font: inherit; padding: 5px 10px; border-radius: 6px; }
.actions button { border: 1px solid #0b8159; background: transparent; color: inherit; cursor: pointer; }
.actions .primary { background: #0b8159; color: white; }
select { margin-top: 6px; max-width: 100%; }
`

const host = document.createElement('simple-vault')
const root = host.attachShadow({ mode: 'closed' })
root.append(Object.assign(document.createElement('style'), { textContent: CSS }))

function el(tag, props, ...children) {
  const e = Object.assign(document.createElement(tag), props)
  e.append(...children.filter((c) => c || c === 0))
  return e
}

/** Whether the page has hidden what we show, or put something over it, so that it is clicked
 * unseen. A key press has no point to check. Not everything: an overlay the pointer passes
 * through, say, goes unnoticed. */
function concealed(e) {
  if (e.detail > 0 && document.elementFromPoint(e.clientX, e.clientY) !== host) return true
  return [host, document.documentElement].some((x) => {
    const style = getComputedStyle(x)
    return style.opacity !== '1' || style.visibility !== 'visible' || style.filter !== 'none'
  })
}

/** A button that acts only on a real click or key press, on something the page has not hidden. */
function button(content, act, className) {
  const b = el('button', { type: 'button', className: className ?? '' }, ...[content].flat())
  b.addEventListener('click', (e) => {
    if (e.isTrusted && !concealed(e)) void act()
  })
  return b
}

function mount(panel) {
  if (!host.isConnected) document.documentElement.append(host)
  root.append(panel)
  return panel
}

// ---------- the box under a login field ----------

let field = null
let box = null
/** The app's answer for this page, for 30 seconds. */
let found = null

function closeBox() {
  box?.remove()
  box = null
}

function place() {
  if (!box || !field) return
  const r = field.getBoundingClientRect()
  box.style.left = `${Math.max(0, r.left)}px`
  box.style.top = `${r.bottom + 4}px`
  box.style.minWidth = `${Math.min(Math.max(r.width, 240), 360)}px`
}

/** Whether `target` is the page's login field: its password, or the user name that goes with it. */
function isLoginField(target) {
  if (!(target instanceof HTMLInputElement)) return false
  const { password, user } = inPage('fields', location.origin)
  return target === password || target === user
}

async function showBox(target) {
  field = target
  if (!found || Date.now() - found.at > 30_000) found = { at: Date.now(), answer: await send({ type: 'matches' }) }
  const answer = found.answer
  if (field !== target || document.activeElement !== target) return
  const rows = []
  if (answer.warning) rows.push(el('p', { className: 'warning', textContent: answer.warning }))
  else if (answer.vaults?.length === 0 && !answer.busy)
    rows.push(button([el('b', { textContent: 'Unlock Simple Vault' }), el('small', { textContent: 'to fill a saved login' })], unlock, 'row'))
  else
    for (const login of answer.logins ?? []) {
      if (!login.password) continue
      const detail = [login.username, login.exact ? '' : `saved for ${login.host}`].filter(Boolean).join(' · ')
      rows.push(button([el('b', { textContent: login.title }), el('small', { textContent: detail })], () => fill(login), 'row'))
    }
  closeBox()
  // Not connected, the app not running, or nothing saved for this page: nothing to show.
  if (!rows.length) return
  box = mount(el('div', { className: 'panel box' }, ...rows))
  // Keeps the focus in the field while clicking.
  box.addEventListener('mousedown', (e) => e.preventDefault())
  box.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return
    closeBox()
    field?.focus()
  })
  place()
}

async function fill(login) {
  const answer = await send({ type: 'fill', vault: login.vault, id: login.id })
  if (answer.error) return box?.replaceChildren(el('p', { className: 'warning', textContent: answer.message ?? 'Simple Vault did not answer.' }))
  closeBox()
  inPage('login', location.origin, answer.username, answer.password)
}

/** Brings up Simple Vault to unlock. Its window goes away again afterwards, and this page asks anew. */
async function unlock() {
  found = null
  await send({ type: 'unlock' })
}

// ---------- offering to save after signing in ----------

let card = null
let captured = 0
/** Open while the page has a login field. A message sent on it as the page goes away still
 * arrives, which a one-off message may not: the browser drops those from a page that is gone. */
let port = null

function connect() {
  if (port || !inPage('fields', location.origin).password) return
  try {
    port = api.runtime.connect({ name: 'page' })
    port.onDisconnect.addListener(() => (port = null))
  } catch {
    port = null
  }
}

/** Hands a login typed into this page to the background, which keeps it for two minutes and
 * prompts this tab to offer it. */
function capture() {
  const form = inPage('read', location.origin)
  if (!form.done || Date.now() - captured < 1000) return
  captured = Date.now()
  const login = { type: 'capture', username: form.username, password: form.password }
  if (port) port.postMessage(login)
  else void send(login)
}

/** Offers to save a login typed in this tab a moment ago, on this page or the one before. Not
 * while a password is asked for again, which is how a failed sign-in looks. */
async function offer() {
  // A card already up stays as it is, with any vault chosen in it; a locked one is asked again.
  if ((card && !card.dataset.locked) || inPage('fields', location.origin).password) return
  const login = await send({ type: 'offer' })
  if (login.status) showCard(login)
}

function showCard(login) {
  card?.remove()
  const close = (never) => {
    card?.remove()
    card = null
    void send({ type: 'dismiss', never })
  }
  const vault = el('select')
  vault.setAttribute('aria-label', 'Vault')
  for (const v of login.vaults) vault.append(new Option(v.name, v.id))
  const save = async () => {
    const answer = await send({ type: 'commit', vault: vault.value })
    text.textContent = answer.error ? (answer.message ?? 'Simple Vault did not answer.') : 'Saved in Simple Vault.'
    vault.remove()
    actions.replaceChildren(button('Close', () => close(false)))
  }
  const notNow = button('Not now', () => close(false))
  const [heading, buttons] =
    login.status === 'locked'
      ? [`Unlock Simple Vault to save the password for ${login.host}.`, [button('Unlock', unlock, 'primary'), notNow]]
      : login.status === 'update'
        ? [`Update the password of “${login.title}”?`, [button('Update', save, 'primary'), notNow]]
        : [`Save the password for ${login.host}?`, [button('Save', save, 'primary'), button('Never for this site', () => close(true)), notNow]]
  const text = el('p', { textContent: heading })
  const actions = el('div', { className: 'actions' }, ...buttons)
  const choose = login.status === 'new' && login.vaults.length > 1 && vault
  card = mount(el('div', { className: 'panel card' }, el('b', { textContent: 'Simple Vault' }), text, login.username && el('small', { textContent: login.username }), choose, actions))
  card.setAttribute('role', 'dialog')
  card.setAttribute('aria-label', 'Simple Vault')
  card.dataset.locked = login.status === 'locked' ? 'yes' : ''
}

// ---------- events ----------

document.addEventListener(
  'focusin',
  (e) => {
    // Focus inside the box or card shows up as on its host.
    if (e.target === host) return
    if (isLoginField(e.target)) {
      connect()
      void showBox(e.target)
    } else closeBox()
  },
  true,
)
document.addEventListener(
  'focusout',
  (e) => {
    if ((e.target === field || e.target === host) && e.relatedTarget !== host && e.relatedTarget !== field) closeBox()
  },
  true,
)
document.addEventListener(
  'click',
  (e) => {
    if (e.target === host) return
    // A field that already had the focus: clicking it again brings the box back.
    if (!box && e.target === document.activeElement && isLoginField(e.target)) void showBox(e.target)
    if (e.target.closest?.('button, [type=submit], [type=image], [role=button]')) capture()
  },
  true,
)
document.addEventListener(
  'keydown',
  (e) => {
    if (box && e.target === field && e.key === 'Escape') closeBox()
    if (box && e.target === field && e.key === 'ArrowDown') {
      e.preventDefault()
      box.querySelector('button')?.focus()
    }
    if (e.key === 'Enter' && e.target instanceof HTMLInputElement && e.target.type === 'password') capture()
  },
  true,
)
document.addEventListener('submit', capture, true)
// The background stops after half a minute of quiet, which closes the line: open it again as a
// password is typed or filled, and as a button is pressed, just before a sign-in.
document.addEventListener(
  'input',
  (e) => {
    if (e.target instanceof HTMLInputElement && e.target.type === 'password') connect()
  },
  true,
)
document.addEventListener(
  'pointerdown',
  (e) => {
    if (e.target.closest?.('button, [type=submit], [type=image], [role=button]')) connect()
  },
  true,
)
addEventListener('scroll', place, { capture: true, passive: true })
addEventListener('resize', place, { passive: true })
// Back from Simple Vault, perhaps unlocked now.
addEventListener('focus', () => {
  found = null
  if (field && document.activeElement === field) void showBox(field)
  if (card?.dataset.locked) void offer()
})

// From the background, after a login was typed in this tab.
api.runtime.onMessage.addListener((message, sender) => {
  if (sender.id === api.runtime.id && !sender.tab && message.type === 'offer') void offer()
})

// A login typed into the page before this one may be waiting.
void offer()
connect()
