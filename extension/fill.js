// Finding and filling a page's login fields. The popup runs `inPage` in the page through the
// scripting API, so it must stay self-contained; the script in pages (content.js) calls it directly.

/** Runs in the page's top frame. Frames inside the page are never touched. */
function inPage(action, origin, first, second) {
  // The tab may have moved since the popup looked at it. A page its site has sandboxed, because it
  // does not trust what is in it, keeps the site's address but has no origin: `self.origin` is "null".
  if (location.origin !== origin || self.origin !== origin) return { moved: true }
  const usable = (e) => !e.disabled && !e.readOnly && e.getClientRects().length > 0 && getComputedStyle(e).visibility !== 'hidden'
  const inputs = [...document.querySelectorAll('input')].filter(usable)
  const passwords = inputs.filter((i) => i.type === 'password')
  const texts = inputs.filter((i) => ['text', 'email', 'tel', 'number'].includes(i.type))
  const hint = (i) => `${i.autocomplete} ${i.name} ${i.id}`.toLowerCase()
  const userFor = (password) =>
    password
      ? texts.filter((i) => i.form === password.form && i.compareDocumentPosition(password) & Node.DOCUMENT_POSITION_FOLLOWING).pop()
      : texts.find((i) => i.type === 'email' || /user|email|login/.test(hint(i)))
  const set = (input, value) => {
    input.focus()
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, value)
    input.dispatchEvent(new Event('input', { bubbles: true }))
    input.dispatchEvent(new Event('change', { bubbles: true }))
  }
  if (action === 'fields') {
    // Only for content.js: the elements themselves, which cannot leave the page.
    const password = passwords.find((i) => i.autocomplete !== 'new-password')
    return { password, user: userFor(password) }
  }
  if (action === 'login') {
    const password = passwords.find((i) => i.autocomplete !== 'new-password')
    const user = userFor(password)
    if (user && first) set(user, first)
    if (password) set(password, second)
    return { done: !!(password || user) }
  }
  if (action === 'code') {
    const field = texts.find((i) => i.autocomplete === 'one-time-code') ?? texts.find((i) => /otp|totp|2fa|mfa|code|token/.test(hint(i))) ?? (texts.length === 1 ? texts[0] : null)
    if (field) set(field, first)
    return { done: !!field }
  }
  if (action === 'new') {
    const marked = passwords.filter((i) => i.autocomplete === 'new-password')
    const fields = marked.length ? marked : passwords.filter((i) => i.autocomplete !== 'current-password' && !/current|old/.test(hint(i)))
    fields.forEach((i) => set(i, first))
    return { done: fields.length > 0 }
  }
  // 'read': on a change-password form the last filled field is the new one.
  const filled = passwords.filter((i) => i.value)
  const password = filled.at(-1)
  return password ? { done: true, username: userFor(passwords[0])?.value ?? '', password: password.value } : { done: false }
}
