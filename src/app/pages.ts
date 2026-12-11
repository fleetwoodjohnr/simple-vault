import {
  Clock, CreditCard, FileKey, Files, FolderLock, FolderTree, Gauge, IdCard, KeyRound, LayoutGrid, Lock, Settings,
  ShieldCheck, Star, StickyNote, Terminal, Trash2, Vault, Webhook, type LucideIcon,
} from 'lucide-react'
import type { Page } from './store'
import type { ItemKind, Summary } from '../lib/types'

export const PAGES: { id: Page; label: string; icon: LucideIcon }[] = [
  { id: 'dashboard', label: 'Dashboard', icon: Gauge },
  { id: 'all', label: 'All Items', icon: LayoutGrid },
  { id: 'passwords', label: 'Passwords', icon: KeyRound },
  { id: 'files', label: 'Files', icon: Files },
  { id: 'folders', label: 'Folders', icon: FolderTree },
  { id: 'notes', label: 'Secure Notes', icon: StickyNote },
  { id: 'cards', label: 'Payment Cards', icon: CreditCard },
  { id: 'identities', label: 'Identities', icon: IdCard },
  { id: 'ssh', label: 'SSH Keys', icon: Terminal },
  { id: 'api', label: 'API Keys', icon: Webhook },
  { id: 'otp', label: 'Authentication Codes', icon: Clock },
  { id: 'favorites', label: 'Favorites', icon: Star },
  { id: 'vaults', label: 'Vaults', icon: Vault },
  { id: 'encrypt', label: 'File Encryption', icon: FileKey },
  { id: 'security', label: 'Security Center', icon: ShieldCheck },
  { id: 'recent', label: 'Recently Modified', icon: Clock },
  { id: 'trash', label: 'Trash', icon: Trash2 },
  { id: 'settings', label: 'Settings', icon: Settings },
]

export const ICONS = { lock: Lock, folder: FolderLock }

const PASSWORD_KINDS: ItemKind[] = ['login', 'app-login', 'wifi', 'email', 'bank', 'database', 'server']

/** Which records a page lists. */
export function pageFilter(page: Page): (i: Summary) => boolean {
  const live = (f: (i: Summary) => boolean) => (i: Summary) => !i.trashed && f(i)
  switch (page) {
    case 'passwords':
      return live((i) => PASSWORD_KINDS.includes(i.kind))
    case 'notes':
      return live((i) => i.kind === 'note')
    case 'cards':
      return live((i) => i.kind === 'card')
    case 'identities':
      return live((i) => i.kind === 'identity')
    case 'ssh':
      return live((i) => i.kind === 'ssh-key')
    case 'api':
      return live((i) => i.kind === 'api-key')
    case 'otp':
      return live((i) => i.totp)
    case 'favorites':
      return live((i) => i.favorite)
    case 'trash':
      return (i) => !!i.trashed
    default:
      return live(() => true)
  }
}

/** The kind a "New" button on this page starts with. */
export const defaultKind: Partial<Record<Page, ItemKind>> = {
  notes: 'note',
  cards: 'card',
  identities: 'identity',
  ssh: 'ssh-key',
  api: 'api-key',
  otp: 'totp',
}
