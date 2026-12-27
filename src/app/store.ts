import { create } from 'zustand'
import { listen } from '@tauri-apps/api/event'
import { api, errorMessage, isCmdError } from '../lib/ipc'
import type { Auth, Info, NodeInfo, Overview, Picked, Summary, Template, Ui, UpdateStatus, VaultStatus } from '../lib/types'
import type { ThemePref } from './theme'

export type Page =
  | 'dashboard' | 'all' | 'passwords' | 'files' | 'folders' | 'notes' | 'cards' | 'identities' | 'ssh' | 'api' | 'otp'
  | 'favorites' | 'vaults' | 'encrypt' | 'security' | 'recent' | 'trash' | 'settings'

export interface Toast { id: number; text: string; kind: 'info' | 'error' | 'success' }
export interface Progress { op: number; label: string; done: number; total: number; started: number }

export type Ask =
  | { kind: 'confirm'; title: string; body: string; action: string; danger?: boolean; resolve: (v: boolean) => void }
  | { kind: 'text'; title: string; label: string; initial: string; secret?: boolean; resolve: (v: string | null) => void }
  | { kind: 'auth'; title: string; keyfile: boolean; resolve: (v: Auth | null) => void }
  | { kind: 'choose'; title: string; options: { value: string; label: string }[]; resolve: (v: string | null) => void }

export type Dialog =
  | { kind: 'palette' }
  | { kind: 'shortcuts' }
  | { kind: 'generator' }
  | { kind: 'new-vault' }
  | { kind: 'sync-download' }
  | { kind: 'import' }
  | { kind: 'help'; topic: import('./Help').Topic }
  | { kind: 'setup' }
  | { kind: 'export'; items?: string[] }
  | { kind: 'restore'; source?: Picked }
  | { kind: 'recovery'; code: string; vault: string }

interface State {
  info: Info | null
  vault: string | null
  page: Page
  items: Summary[]
  nodes: NodeInfo[]
  templates: Template[]
  overview: Overview | null
  theme: ThemePref
  dark: boolean
  accent: string
  toasts: Toast[]
  progress: Progress | null
  ask: Ask | null
  dialog: Dialog | null
  /** Set after unlocking with a recovery key, until a new password is chosen. */
  recovered: { vault: string; code: string } | null
  /** The result of the last update check. */
  update: UpdateStatus | null
  /** A package being viewed, independent of any vault. */
  pkg: Picked | null
  /** Files dropped on the window, waiting for the current page to take them. */
  dropped: Picked | null
  /** What was last added to the vault, so the originals can be offered for removal. */
  originals: Picked | null
  /** A record or file the current page should open. */
  focus: string | null
  /** Command for the current page (new record, etc.). */
  request: string | null
}

export const useApp = create<State>(() => ({
  info: null,
  vault: null,
  page: 'dashboard',
  items: [],
  nodes: [],
  templates: [],
  overview: null,
  theme: 'system',
  dark: false,
  accent: 'emerald',
  toasts: [],
  progress: null,
  update: null,
  recovered: null,
  ask: null,
  dialog: null,
  pkg: null,
  dropped: null,
  originals: null,
  focus: null,
  request: null,
}))

export const set = useApp.setState
export const get = useApp.getState

export const currentVault = (): VaultStatus | undefined => get().info?.vaults.find((v) => v.id === get().vault)
export const isOpen = () => !!currentVault()?.unlocked
export const ui = (): Ui => get().info?.ui ?? {}

export async function setUi(patch: Partial<Ui>) {
  const info = get().info
  if (!info) return
  const next = { ...(info.ui ?? {}), ...patch }
  set({ info: { ...info, ui: next } })
  await run(() => api.setUi(next))
}

let toastId = 0
export function toast(text: string, kind: Toast['kind'] = 'info') {
  const id = ++toastId
  set({ toasts: [...get().toasts.slice(-3), { id, text, kind }] })
  setTimeout(() => set({ toasts: get().toasts.filter((t) => t.id !== id) }), kind === 'error' ? 8000 : 4000)
}

/** Simple Vault Reader shares the package screens but has no vaults to reload. */
const READER = typeof location !== 'undefined' && location.pathname.endsWith('reader.html')

/** Reloads everything the window shows from the backend. */
export async function refresh() {
  if (READER) return
  const info = await api.appInfo()
  if (info.notice) toast(info.notice, 'error')
  let vault = get().vault
  if (!vault || !info.vaults.some((v) => v.id === vault)) {
    vault = info.prefs.default_vault ?? info.vaults.find((v) => v.unlocked)?.id ?? info.vaults[0]?.id ?? null
  }
  const open = info.vaults.find((v) => v.id === vault)?.unlocked
  if (open && vault) {
    const [items, nodes, overview, templates] = await Promise.all([
      api.itemsList(vault),
      api.filesList(vault),
      api.vaultOverview(vault),
      api.templatesList(vault),
    ])
    set({ info, vault, items, nodes, overview, templates })
  } else {
    // Nothing of a locked vault stays in the window.
    set({ info, vault, items: [], nodes: [], overview: null, templates: [], focus: null })
  }
}

export async function selectVault(id: string) {
  set({ vault: id, focus: null, items: [], nodes: [], overview: null, originals: null })
  await run(refresh)
}

export const go = (page: Page) => set({ page, focus: null })

/** Runs an action, showing any error. Cancellation is silent. */
export async function run<T>(action: () => Promise<T> | T): Promise<T | undefined> {
  try {
    return await action()
  } catch (e) {
    if (isCmdError(e) && e.code === 'cancelled') return undefined
    // Locked underneath us: the lock screen says it better than a message.
    if (isCmdError(e) && e.code === 'locked') await refresh()
    else toast(errorMessage(e), 'error')
    return undefined
  }
}

/** `run`, then reload. */
export async function mutate<T>(action: () => Promise<T>): Promise<T | undefined> {
  const result = await run(action)
  await run(refresh)
  return result
}

let opId = 0
/** A long operation with a progress dialog and a Cancel button. */
export async function runOp<T>(label: string, action: (op: number) => Promise<T>): Promise<T | undefined> {
  const op = ++opId
  set({ progress: { op, label, done: 0, total: 0, started: Date.now() } })
  const result = await run(() => action(op))
  if (get().progress?.op === op) set({ progress: null })
  await run(refresh)
  return result
}

export const confirm = (title: string, body: string, action: string, danger = false) =>
  new Promise<boolean>((resolve) => set({ ask: { kind: 'confirm', title, body, action, danger, resolve } }))
export const askText = (title: string, label: string, initial = '') =>
  new Promise<string | null>((resolve) => set({ ask: { kind: 'text', title, label, initial, resolve } }))
/** Like `askText`, but masked. */
export const askSecret = (title: string, label: string) =>
  new Promise<string | null>((resolve) => set({ ask: { kind: 'text', title, label, initial: '', secret: true, resolve } }))
export const askAuth = (title: string) =>
  new Promise<Auth | null>((resolve) => set({ ask: { kind: 'auth', title, keyfile: !!get().overview?.keyfile, resolve } }))
export const choose = (title: string, options: { value: string; label: string }[]) =>
  new Promise<string | null>((resolve) => set({ ask: { kind: 'choose', title, options, resolve } }))

/**
 * For what `withAuth` cannot wrap because it opens a dialog of its own: the password if this vault wants it before
 * giving anything out, `null` if it does not, `undefined` if the person backs out.
 */
export const authIfAsked = async (title: string): Promise<Auth | null | undefined> =>
  get().overview?.settings.reauth_reveal ? ((await askAuth(title)) ?? undefined) : null

/** Runs a command that may demand the master password first. `undefined` if the person backs out. */
export async function withAuth<T>(title: string, action: (auth: Auth | null) => Promise<T>): Promise<T | undefined> {
  try {
    return await action(null)
  } catch (e) {
    if (!isCmdError(e) || e.code !== 'reauth') throw e
    const auth = await askAuth(title)
    return auth ? action(auth) : undefined
  }
}

export async function lockAll() {
  await run(() => api.vaultLock(null))
  await run(refresh)
}

/** Copied text is cleared by the backend; tell the person when. */
export const copied = (seconds: number, what = 'Copied') =>
  toast(seconds > 0 ? `${what}. The clipboard clears in ${seconds} s.` : `${what}.`, 'success')

export async function startEvents() {
  await listen<[string[], string]>('locked', async () => {
    // Drop anything sensitive before doing anything else.
    set({ items: [], nodes: [], overview: null, templates: [], focus: null, dialog: null, pkg: null, dropped: null, originals: null, recovered: null, progress: null })
    get().ask?.resolve(null as never)
    set({ ask: null })
    await run(refresh)
  })
  await listen('changed', () => run(refresh))
  await listen<[string, string]>('pair-request', async ({ payload: [name, code] }) => {
    get().ask?.resolve(null as never)
    const allow = await confirm(
      'Connect a browser?',
      `The Simple Vault extension in “${name}” asks to fill your logins. Allow it only if you just pressed Connect there and it shows the code ${code}.`,
      'Allow',
    )
    await run(() => api.browserPairAnswer(!!allow))
  })
  await listen<{ op: number; done: number; total: number }>('progress', ({ payload }) => {
    const p = get().progress
    if (p && p.op === payload.op) set({ progress: { ...p, done: payload.done, total: payload.total } })
  })
  await listen<[Picked, number, number]>('dropped', ({ payload }) => set({ dropped: payload[0] }))
  const incoming = async () => {
    for (const picked of await api.takeIncoming()) await openIncoming(picked)
  }
  await listen('incoming', () => run(incoming))
  await run(incoming)
}

/** A file the system asked us to open. */
export async function openIncoming(picked: Picked) {
  const name = picked.names[0]?.toLowerCase() ?? ''
  if (picked.to_vault) {
    // The Files page adds it, once the vault is unlocked if it is not.
    if (get().info?.vaults.length === 0) toast('Create a vault first, then send the file again.', 'error')
    else set({ page: 'files', dropped: picked })
  } else if (/\.(svpack|svfile)(\.\d{3})?$/.test(name)) set({ pkg: picked })
  else if (name.endsWith('.svault')) {
    const id = await run(() => api.vaultAdd(picked.token))
    if (id) await selectVault(id)
  } else if (name.endsWith('.svbackup') || name.endsWith('.svbm')) set({ dialog: { kind: 'restore', source: picked } })
  else if (isOpen()) {
    const what = await choose(picked.names.length > 1 ? `${picked.names.length} items` : picked.names[0], [
      { value: 'encrypt', label: 'Make an encrypted package' },
      { value: 'files', label: 'Add to the open vault' },
    ])
    if (what) set({ page: what as 'encrypt' | 'files', dropped: picked })
  } else set({ page: 'encrypt', dropped: picked })
}

/** Checks for a new release. Automatic checks stay quiet unless there is something to say. */
export async function checkForUpdates(automatic: boolean) {
  try {
    const status = await api.updateCheck(automatic)
    if (!status) return
    set({ update: status })
    if (status.version) toast(`Simple Vault ${status.version} is available. See Settings.`, 'success')
    else if (status.stale) toast('The release information has expired, so updates cannot be confirmed.', 'error')
    else if (!automatic) toast('Simple Vault is up to date', 'success')
  } catch (e) {
    set({ update: null })
    if (!automatic) toast(errorMessage(e), 'error')
  }
}

export async function installUpdate() {
  const version = get().update?.version
  if (!version || !(await confirm(`Install ${version}?`, 'All vaults are locked, the app is replaced and restarts. Your vaults are not touched. Your computer may ask for your password to install it.', 'Install'))) return
  await runOp('Downloading and verifying', (op) => api.updateInstall(op))
}
