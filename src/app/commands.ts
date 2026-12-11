// One registry for buttons, the command palette and keyboard shortcuts (Simple Suite pattern).
// Shortcuts can be reassigned in Settings.

export interface Command {
  id: string
  label: string
  keys?: string
  /** Also runs while typing in a field. */
  global?: boolean
  /** Needs an unlocked vault. */
  needsOpen?: boolean
  run: () => unknown
}

export const isMac = typeof navigator !== 'undefined' && /Mac/i.test(navigator.platform)

const commands = new Map<string, Command>()
let overrides: Record<string, string> = {}
let isOpen = () => false

export const define = (c: Command) => commands.set(c.id, c)
export const allCommands = () => [...commands.values()]
export const configure = (shortcuts: Record<string, string> | undefined, open: () => boolean) => {
  overrides = shortcuts ?? {}
  isOpen = open
}

export const shortcutFor = (id: string): string | undefined => overrides[id] ?? commands.get(id)?.keys

export const available = (c: Command) => !c.needsOpen || isOpen()

export async function runCommand(id: string) {
  const c = commands.get(id)
  if (c && available(c)) await c.run()
}

export function formatShortcut(s: string | undefined): string {
  if (!s) return ''
  return s
    .split('-')
    .map((k) => {
      if (k === 'Mod') return isMac ? '⌘' : 'Ctrl'
      if (k === 'Shift') return isMac ? '⇧' : 'Shift'
      if (k === 'Alt') return isMac ? '⌥' : 'Alt'
      return k.length === 1 ? k.toUpperCase() : k
    })
    .join(isMac ? '' : '+')
}

type Keys = Pick<KeyboardEvent, 'key' | 'code' | 'ctrlKey' | 'metaKey' | 'altKey' | 'shiftKey'>

/** `Mod-Shift-l`, `Alt-1`, `F5`. */
export function eventToShortcut(e: Keys): string {
  const parts: string[] = []
  const mod = isMac ? e.metaKey : e.ctrlKey
  if (mod) parts.push('Mod')
  if (e.altKey) parts.push('Alt')
  let key = e.key
  if ((mod || e.altKey) && /^(Key[A-Z]|Digit\d)$/.test(e.code)) key = e.code.replace(/^(Key|Digit)/, '').toLowerCase()
  else if (key.length === 1) key = key.toLowerCase()
  if (e.shiftKey) parts.push('Shift')
  parts.push(key)
  return parts.join('-')
}

/** The form the system-wide shortcut registry understands: `CommandOrControl+Shift+Space`. */
export function accelerator(shortcut: string): string {
  return shortcut
    .split('-')
    .map((k) => (k === 'Mod' ? 'CommandOrControl' : k === ' ' ? 'Space' : k.length === 1 ? k.toUpperCase() : k))
    .join('+')
}

export function handleKeydown(e: KeyboardEvent) {
  if (e.isComposing) return
  const combo = eventToShortcut(e)
  // A bare character is typing, never a shortcut.
  if (!combo.startsWith('Mod') && !combo.startsWith('Alt') && !/^F\d/.test(combo)) return
  const inField = !!(e.target as HTMLElement | null)?.closest?.('input, textarea, select, [role=dialog], [role=menu]')
  for (const c of commands.values()) {
    if (shortcutFor(c.id) !== combo) continue
    if ((inField && !c.global) || !available(c)) return
    e.preventDefault()
    e.stopPropagation()
    void c.run()
    return
  }
}
