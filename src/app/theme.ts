import { set } from './store'

/** Kept in localStorage (not in a vault) so it applies before the first paint and on the lock screen. */
export type ThemePref = 'light' | 'dark' | 'system'
const KEY = 'simple-vault-theme'
const DARK = '(prefers-color-scheme: dark)'

export function storedTheme(): ThemePref {
  const v = localStorage.getItem(KEY)
  return v === 'light' || v === 'dark' ? v : 'system'
}

let current: ThemePref = 'system'

export function applyTheme(pref: ThemePref) {
  current = pref
  localStorage.setItem(KEY, pref)
  const dark = pref === 'dark' || (pref === 'system' && matchMedia(DARK).matches)
  document.documentElement.classList.toggle('dark', dark)
  set({ dark })
}

export function startTheme() {
  applyTheme(storedTheme())
  matchMedia(DARK).addEventListener('change', () => current === 'system' && applyTheme('system'))
}

/** Interface scaling, 80%–150%. */
export const applyScale = (scale: number | undefined) =>
  document.documentElement.style.setProperty('--ui-scale', String(Math.min(1.5, Math.max(0.8, scale ?? 1))))
