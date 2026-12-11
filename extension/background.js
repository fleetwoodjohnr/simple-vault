// Talks to the Simple Vault app. Pairing lives here because the popup closes as soon as you
// switch to the app to allow the connection.
const api = globalThis.browser ?? globalThis.chrome
const HOST = 'dev.simplevault.browser'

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

async function pair(brave) {
  const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1_000_000).padStart(6, '0')
  await api.storage.local.set({ pairing: { code } })
  const name = /Firefox\//.test(navigator.userAgent) ? 'Firefox' : /Edg\//.test(navigator.userAgent) ? 'Edge' : brave ? 'Brave' : 'Chrome or Chromium'
  const answer = await ask({ type: 'pair', name, code })
  if (answer.token) await api.storage.local.set({ token: answer.token, pairing: null })
  else await api.storage.local.set({ pairing: { failed: answer.message ?? 'The connection failed.' } })
}

api.runtime.onMessage.addListener((message, sender, reply) => {
  // Only this extension's own pages. There are no content scripts.
  if (sender.id !== api.runtime.id) return
  if (message.type === 'pair') {
    void pair(message.brave === true)
    reply({})
    return
  }
  void (async () => {
    const { token } = await api.storage.local.get('token')
    const answer = await ask({ ...message.request, token: token ?? '' })
    if (answer.error === 'unpaired') await api.storage.local.remove('token')
    reply(answer)
  })()
  return true
})
