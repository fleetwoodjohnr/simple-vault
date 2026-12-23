// Shapes returned by the Rust commands.

export type FieldKind = 'text' | 'secret' | 'secret-text' | 'url' | 'email' | 'totp' | 'multiline' | 'date'
export type ItemKind =
  | 'login' | 'app-login' | 'wifi' | 'email' | 'bank' | 'card' | 'identity' | 'license' | 'api-key'
  | 'ssh-key' | 'database' | 'server' | 'recovery-codes' | 'note' | 'crypto-wallet' | 'totp' | 'custom'

export type Kdf =
  | { name: 'argon2id'; m_kib: number; t: number; p: number }
  | { name: 'scrypt'; log_n: number; r: number; p: number }
  | { name: 'pbkdf2-sha256'; iterations: number }

export type ProfileName = 'performance' | 'balanced' | 'strong' | 'maximum'
export type Strength = { profile: ProfileName } | { cipher: number; kdf: Kdf }

export interface BackupPlan { dir: string | null; every_hours: number; keep: number; last: number }

export interface VaultStatus {
  id: string
  name: string
  path: string
  color: string
  icon: string
  available: boolean
  unlocked: boolean
  backup: BackupPlan
}

export interface Prefs {
  clipboard_seconds: number
  default_vault: string | null
  close_to_tray: boolean
  content_protection: boolean
  update_check: boolean
  update_channel: 'stable' | 'beta'
  update_interval_hours: number
  global_shortcut: string
  notifications: boolean
  start_at_login: boolean
}

export interface Info {
  version: string
  platform: string
  portable: boolean
  tray: boolean
  /** Whether it can start itself at login here. */
  autostart: boolean
  default_folder: string
  vaults: VaultStatus[]
  prefs: Prefs
  ui: Ui | null
  kinds: { kind: ItemKind; label: string; template: [string, FieldKind][] }[]
  profiles: { name: ProfileName; cipher: number; cipher_name: string; kdf: Kdf }[]
  ciphers: [number, string][]
  notice: string | null
}

/** Interface preferences, stored by the backend and owned here. */
export interface Ui {
  nav?: { collapsed: boolean; hidden: string[] }
  view?: 'list' | 'grid'
  scale?: number
  widgets?: { order: string[]; hidden: string[] }
  shortcuts?: Record<string, string>
  privacy?: boolean
  /** Fill a new record's password with a generated one (default on). */
  autofill?: boolean
}

export interface Summary {
  id: string
  kind: ItemKind
  title: string
  subtitle: string
  url: string
  tags: string[]
  category: string
  favorite: boolean
  created: number
  modified: number
  accessed: number
  expires: number | null
  trashed: number | null
  totp: boolean
  password: boolean
  attachments: number
}

export interface Detail extends Summary {
  fields: { name: string; kind: FieldKind; value: string | null; empty: boolean }[]
  notes: string
  rotate_days: number
  password_changed: number
  files: { id: string; name: string; size: number }[]
  history: [string, number][]
}

export interface ItemInput {
  id: string | null
  kind: ItemKind
  title: string
  fields: { name: string; kind: FieldKind; value: string | null; previous?: string }[]
  notes: string
  category: string
  tags: string[]
  favorite: boolean
  expires: number | null
  rotate_days: number
}

export interface Template { id: string; name: string; category: string; fields: [string, FieldKind][] }

export interface NodeInfo {
  id: string
  parent: string | null
  name: string
  dir: boolean
  size: number
  created: number
  modified: number
  favorite: boolean
  tags: string[]
  description: string
  trashed: number | null
  versions: number
}

export interface VersionInfo { index: number; size: number; added: number; mtime: number; current: boolean }
export interface ImportReport { files: number; folders: number; bytes: number; skipped: [string, string][] }

export interface Settings {
  auto_lock_minutes: number
  lock_on_minimize: boolean
  lock_on_close: boolean
  lock_on_sleep: boolean
  lock_on_screen_lock: boolean
  reauth_reveal: boolean
  versions_kept: number
  trash_days: number
  rotate_days: number
  quota_mb: number
  activity_log: boolean
  index_contents: boolean
  modified: number
}

export interface SlotInfo { id: string; kind: 'password' | 'recovery' | 'device' | 'hello' | 'fido2'; label: string; created: number; here: boolean }
export interface VaultPeek { cipher: string; kdf: Kdf | null; keyfile: boolean; hardware: boolean; slots: SlotInfo[] }

export interface Overview {
  records: number
  passwords: number
  files: number
  folders: number
  bytes: number
  disk: number
  cipher: string
  kdf: Kdf | null
  keyfile: boolean
  slots: SlotInfo[]
  settings: Settings
  warnings: string[]
}

export interface Event { at: number; kind: string; detail: string }
export interface Report {
  objects: number
  missing: string[]
  corrupt: string[]
  damaged_snapshots: string[]
  interrupted: string[]
  unreferenced: string[]
}

export interface Picked {
  token: number
  names: string[]
  paths: string[]
  folder: boolean
  /** Sent by another program to be saved in a vault. */
  to_vault: boolean
}
export interface PackagePeek { cipher: string; kdf: Kdf | null; keyfile: boolean; single_file: boolean }
export interface PackageEntry { index: number; path: string; dir: boolean; size: number; mtime: number }
export interface OpenedPackage { handle: number; entries: PackageEntry[]; cipher: string; compressed: boolean }

export interface Generated { value: string; bits: number }
export type Recipe =
  | { mode: 'password'; length: number; lower: boolean; upper: boolean; digits: boolean; symbols: boolean; custom: string; exclude: string; avoid_ambiguous: boolean }
  | { mode: 'pronounceable'; length: number }
  | { mode: 'passphrase'; words: number; separator: string; capitalize: boolean; number: boolean }
  | { mode: 'pin'; length: number }
  | { mode: 'username' }
  | { mode: 'recovery-codes'; count: number }

export interface PasswordStrength { score: number; guesses_log10: number; crack_time: string; warning: string; suggestions: string[] }
export interface Auth { password: string; keyfile: number | null }
export interface Credential { password?: string; keyfile?: number | null; recovery?: string }
export interface Preview { created: number; records: number; files: number; bytes: number; recent: string[] }
export interface Hit { vault: string; items: string[]; files: string[] }
export interface Code { code: string; remaining: number | null; period: number | null }
export interface UpdateStatus { current: string; version: string | null; notes: string | null; stale: boolean; blocked: string | null }

export type Target =
  | 'title' | 'username' | 'password' | 'url' | 'notes' | 'totp' | 'category' | 'tags' | 'favorite'
  | 'type' | 'fields' | 'field' | 'secret' | 'skip'
export interface ImportSource { file: number; password: string | null; keyfile: number | null; mapping: Target[] | null }
export interface ImportPreview {
  format: string
  columns: { name: string; target: Target }[]
  rows: { title: string; username: string; kind: ItemKind; matched: 'new' | 'identical' | 'differs'; attachments: number }[]
  warnings: string[]
}
export interface Imported { added: number; updated: number; skipped: number; attachments: number; warnings: string[] }
export type ExportFormat = 'package' | 'kdbx' | 'json' | 'csv'
export interface ExportRequest { items: string[] | null; format: ExportFormat; dest: number; password: string; strength: Strength }

export type Issue = 'weak' | 'reused' | 'duplicate' | 'expired' | 'expiring' | 'old' | 'insecure-site' | 'no-code'
export interface Finding { id: string; title: string; issue: Issue; detail: string }
export interface Breached { id: string; title: string; count: number }
export interface Removed { removed: number; kept: [string, string][] }
export interface RemoteInfo { kind: 'webdav' | 's3'; url: string; username: string; region: string }
export interface RemoteInput extends RemoteInfo { secret: string }
export interface SyncReport { downloaded: number; uploaded: number; incomplete: number }
export interface SyncDownload { remote: RemoteInput; name: string; folder: number | null; password: string; keyfile: number | null }
export interface BrowserPairing { name: string; origin: string; token: string; added: number }
export interface DriveStatus { available: boolean; path: string | null }
/** A browser that was found, and where its copy of the extension is. */
export interface BrowserSetup { name: string; firefox: boolean; page: string; folder: string }
export interface BrowserStatus { os: 'linux' | 'macos' | 'windows'; available: boolean; enabled: boolean; browsers: BrowserSetup[]; pairings: BrowserPairing[] }
