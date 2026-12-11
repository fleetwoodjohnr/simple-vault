import { ACCENTS } from './accents'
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
  set({ theme: pref, dark })
}

export function startTheme() {
  applyAccent(storedAccent())
  applyTheme(storedTheme())
  matchMedia(DARK).addEventListener('change', () => current === 'system' && applyTheme('system'))
}

const ACCENT_KEY = 'simple-vault-accent'

export const storedAccent = () => ACCENTS.find((a) => a.id === localStorage.getItem(ACCENT_KEY))?.id ?? ACCENTS[0].id

/** public/theme-boot.js does the same before the first paint. */
export function applyAccent(id: string) {
  const a = ACCENTS.find((x) => x.id === id) ?? ACCENTS[0]
  localStorage.setItem(ACCENT_KEY, a.id)
  document.documentElement.style.setProperty('--accent', a.color)
  set({ accent: a.id })
}

/** Interface scaling, 80%–150%. */
export const applyScale = (scale: number | undefined) =>
  document.documentElement.style.setProperty('--ui-scale', String(Math.min(1.5, Math.max(0.8, scale ?? 1))))
