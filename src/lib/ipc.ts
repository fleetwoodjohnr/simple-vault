// Every command the window may call, typed. src-tauri/build.rs holds the matching allow-list.

import { invoke } from '@tauri-apps/api/core'
import type * as T from './types'

export interface CmdError { code: string; message: string }
export const isCmdError = (e: unknown): e is CmdError => typeof e === 'object' && e !== null && 'code' in e && 'message' in e
export const errorMessage = (e: unknown) => (isCmdError(e) ? e.message : String(e))

const call = <R>(command: string, args?: Record<string, unknown>) => invoke<R>(command, args)

export const api = {
  pick: (kind: 'files' | 'folder' | 'open' | 'save', title?: string, kindFilter?: string, suggested?: string) =>
    call<T.Picked | null>('pick', { kind, title, kindFilter, suggested }),
  takeIncoming: () => call<T.Picked[]>('take_incoming'),
  cancelOp: (op: number) => call<void>('cancel_op', { op }),

  packagePeek: (token: number) => call<T.PackagePeek>('package_peek', { token }),
  packageOpen: (token: number, password: string, keyfileToken: number | null) =>
    call<T.OpenedPackage>('package_open', { token, password, keyfileToken }),
  packageClose: (handle: number) => call<void>('package_close', { handle }),
  packageVerify: (handle: number, op: number) => call<number>('package_verify', { handle, op }),
  packageExtract: (handle: number, indices: number[] | null, dest: number, op: number) =>
    call<number>('package_extract', { handle, indices, dest, op }),
  packagePreview: (handle: number, index: number) => call<ArrayBuffer>('package_preview', { handle, index }),
  packageChangePassword: (handle: number, password: string, keyfileToken: number | null) =>
    call<T.OpenedPackage>('package_change_password', { handle, password, keyfileToken }),
  packageEdit: (handle: number, remove: number[], add: number | null, op: number) =>
    call<T.OpenedPackage>('package_edit', { handle, remove, add, op }),

  appInfo: () => call<T.Info>('app_info'),
  setPrefs: (prefs: T.Prefs) => call<void>('set_prefs', { prefs }),
  setUi: (ui: T.Ui) => call<void>('set_ui', { ui }),
  vaultCreate: (vault: { name: string; folder: number | null; password: string; strength: T.Strength; keyfile: number | null; recovery: boolean }) =>
    call<{ id: string; recovery_code: string | null }>('vault_create', { vault }),
  vaultAdd: (token: number) => call<string>('vault_add', { token }),
  vaultForget: (id: string) => call<void>('vault_forget', { id }),
  vaultStyle: (id: string, color: string, icon: string) => call<void>('vault_style', { id, color, icon }),
  vaultPeek: (id: string) => call<T.VaultPeek>('vault_peek', { id }),
  vaultUnlock: (id: string, password: string, keyfileToken: number | null) => call<string[]>('vault_unlock', { id, password, keyfileToken }),
  syncGet: (id: string) => call<T.RemoteInfo | null>('sync_get', { id }),
  syncSet: (id: string, remote: T.RemoteInput | null, auth: T.Auth) => call<void>('sync_set', { id, remote, auth }),
  syncNow: (id: string, op: number) => call<T.SyncReport>('sync_now', { id, op }),
  syncDownload: (from: T.SyncDownload, op: number) => call<string>('sync_download', { from, op }),
  driveGet: (id: string) => call<T.DriveStatus>('drive_get', { id }),
  driveOpen: (id: string, writable: boolean, auth: T.Auth | null) => call<string>('drive_open', { id, writable, auth }),
  driveShow: (id: string) => call<void>('drive_show', { id }),
  driveClose: (id: string) => call<void>('drive_close', { id }),
  browserGet: () => call<T.BrowserStatus>('browser_get'),
  browserSet: (enabled: boolean, id: string | null, auth: T.Auth | null) => call<void>('browser_set', { enabled, id, auth }),
  browserPairAnswer: (allow: boolean) => call<void>('browser_pair_answer', { allow }),
  browserUnpair: (token: string) => call<void>('browser_unpair', { token }),
  firefoxKey: (id: string) => call<string | null>('firefox_key', { id }),
  firefoxSign: (id: string, issuer: string | null, secret: string | null) => call<string>('firefox_sign', { id, issuer, secret }),
  helloAvailable: () => call<boolean>('hello_available'),
  vaultEnableHello: (id: string, auth: T.Auth) => call<void>('vault_enable_hello', { id, auth }),
  vaultUnlockHello: (id: string) => call<string[]>('vault_unlock_hello', { id }),
  securityKeyAvailable: () => call<boolean>('security_key_available'),
  vaultEnableSecurityKey: (id: string, auth: T.Auth, pin: string) => call<void>('vault_enable_security_key', { id, auth, pin }),
  vaultUnlockSecurityKey: (id: string, pin: string) => call<string[]>('vault_unlock_security_key', { id, pin }),
  keyringAvailable: () => call<boolean>('keyring_available'),
  vaultEnableKeyring: (id: string, auth: T.Auth) => call<void>('vault_enable_keyring', { id, auth }),
  vaultUnlockKeyring: (id: string) => call<string[]>('vault_unlock_keyring', { id }),
  vaultUnlockRecovery: (id: string, code: string) => call<string[]>('vault_unlock_recovery', { id, code }),
  vaultLock: (id: string | null) => call<void>('vault_lock', { id }),
  vaultOverview: (id: string) => call<T.Overview>('vault_overview', { id }),
  vaultSetSettings: (id: string, settings: T.Settings, auth: T.Auth | null) => call<void>('vault_set_settings', { id, settings, auth }),
  vaultChangePassword: (id: string, auth: T.Auth | null, password: string, newKeyfile: number | null, kdf: T.Kdf | null, recovery: string | null = null) =>
    call<void>('vault_change_password', { id, auth, recovery, password, newKeyfile, kdf }),
  activity: () => call<void>('activity'),
  vaultVerifyRecovery: (id: string, code: string) => call<boolean>('vault_verify_recovery', { id, code }),
  recoverySave: (id: string, code: string, token: number, password: string | null = null) =>
    call<void>('recovery_save', { id, code, token, password }),
  vaultNewRecovery: (id: string, auth: T.Auth) => call<string>('vault_new_recovery', { id, auth }),
  vaultRemoveSlot: (id: string, auth: T.Auth, slot: string) => call<void>('vault_remove_slot', { id, auth, slot }),
  vaultRotate: (id: string, auth: T.Auth, strength: T.Strength, backupTo: number, op: number) =>
    call<string | null>('vault_rotate', { id, auth, strength, backupTo, op }),
  vaultCheck: (id: string, op: number) => call<T.Report>('vault_check', { id, op }),
  vaultLog: (id: string) => call<T.Event[]>('vault_log', { id }),
  keyfileNew: (token: number) => call<void>('keyfile_new', { token }),
  benchmark: (kdf: T.Kdf) => call<number>('benchmark', { kdf }),

  itemsList: (id: string) => call<T.Summary[]>('items_list', { id }),
  itemDetail: (id: string, item: string) => call<T.Detail>('item_detail', { id, item }),
  itemReveal: (id: string, item: string, field: number, auth: T.Auth | null) => call<string>('item_reveal', { id, item, field, auth }),
  itemRevealHistory: (id: string, item: string, index: number, auth: T.Auth | null) =>
    call<string>('item_reveal_history', { id, item, index, auth }),
  itemCopy: (id: string, item: string, field: number, auth: T.Auth | null) => call<number>('item_copy', { id, item, field, auth }),
  itemCopyMain: (id: string, item: string, which: 'password' | 'username', auth: T.Auth | null) =>
    call<number>('item_copy_main', { id, item, which, auth }),
  copyText: (text: string) => call<number>('copy_text', { text }),
  itemSave: (id: string, input: T.ItemInput) => call<string>('item_save', { id, input }),
  itemBulk: (id: string, ids: string[], edit: { favorite?: boolean; category?: string; add_tags?: string[]; remove_tags?: string[] }) =>
    call<void>('item_bulk', { id, ids, edit }),
  itemDuplicate: (id: string, item: string) => call<string>('item_duplicate', { id, item }),
  itemTrash: (id: string, ids: string[], trashed: boolean) => call<void>('item_trash', { id, ids, trashed }),
  itemPurge: (id: string, ids: string[]) => call<void>('item_purge', { id, ids }),
  transfer: (from: string, to: string, itemIds: string[], nodeIds: string[], remove: boolean, op: number, auth: T.Auth | null) =>
    call<void>('transfer', { from, to, itemIds, nodeIds, remove, op, auth }),
  search: (query: string) => call<T.Hit[]>('search', { query }),
  itemOtp: (id: string, item: string, field: number, auth: T.Auth | null) => call<T.Code>('item_otp', { id, item, field, auth }),
  itemOtpNext: (id: string, item: string, field: number) => call<void>('item_otp_next', { id, item, field }),
  qrRead: (token: number) => call<string>('qr_read', { token }),
  passwordGenerate: (recipe: T.Recipe, count?: number) => call<T.Generated[]>('password_generate', { recipe, count }),
  passwordStrength: (password: string) => call<T.PasswordStrength>('password_strength', { password }),
  itemAttach: (id: string, item: string, token: number, op: number) => call<void>('item_attach', { id, item, token, op }),
  attachmentExport: (id: string, item: string, attachment: string, dest: number, auth: T.Auth | null) =>
    call<void>('attachment_export', { id, item, attachment, dest, auth }),
  itemDetach: (id: string, item: string, attachment: string) => call<void>('item_detach', { id, item, attachment }),
  openWebsite: (id: string, item: string) => call<void>('open_website', { id, item }),
  templatesList: (id: string) => call<T.Template[]>('templates_list', { id }),
  templateSave: (id: string, name: string, category: string, fields: [string, T.FieldKind][]) =>
    call<void>('template_save', { id, name, category, fields }),
  templateDelete: (id: string, template: string) => call<void>('template_delete', { id, template }),

  filesList: (id: string) => call<T.NodeInfo[]>('files_list', { id }),
  folderNew: (id: string, parent: string | null, name: string) => call<string>('folder_new', { id, parent, name }),
  nodeRename: (id: string, node: string, name: string) => call<void>('node_rename', { id, node, name }),
  nodeDetails: (id: string, node: string, description: string, tags: string[], favorite: boolean) =>
    call<void>('node_details', { id, node, description, tags, favorite }),
  nodeMove: (id: string, ids: string[], parent: string | null) => call<void>('node_move', { id, ids, parent }),
  nodeDuplicate: (id: string, ids: string[], parent: string | null, op: number) => call<void>('node_duplicate', { id, ids, parent, op }),
  nodeTrash: (id: string, ids: string[], trashed: boolean) => call<void>('node_trash', { id, ids, trashed }),
  nodePurge: (id: string, ids: string[]) => call<void>('node_purge', { id, ids }),
  filesImport: (id: string, token: number, parent: string | null, onConflict: 'keep-both' | 'new-version' | 'skip', op: number) =>
    call<T.ImportReport>('files_import', { id, token, parent, onConflict, op }),
  filesExport: (id: string, ids: string[], dest: number, op: number, auth: T.Auth | null) =>
    call<number>('files_export', { id, ids, dest, op, auth }),
  filePreview: (id: string, node: string, auth: T.Auth | null) => call<ArrayBuffer>('file_preview', { id, node, auth }),
  fileVersions: (id: string, node: string) => call<T.VersionInfo[]>('file_versions', { id, node }),
  versionRestore: (id: string, node: string, index: number) => call<void>('version_restore', { id, node, index }),
  versionDelete: (id: string, node: string, index: number) => call<void>('version_delete', { id, node, index }),
  filesDuplicates: (id: string) => call<string[][]>('files_duplicates', { id }),
  importPreview: (id: string, source: T.ImportSource) => call<T.ImportPreview>('import_preview', { id, source }),
  importApply: (id: string, source: T.ImportSource, duplicates: string, leaveOut: number[]) =>
    call<T.Imported>('import_apply', { id, source, duplicates, leaveOut }),
  exportRecords: (id: string, request: T.ExportRequest, auth: T.Auth) => call<string>('export_records', { id, export: request, auth }),
  healthCheck: (id: string) => call<T.Finding[]>('health_check', { id }),
  healthBreaches: (id: string, op: number) => call<T.Breached[]>('health_breaches', { id, op }),
  integrationGet: () => call<boolean | null>('integration_get'),
  integrationSet: (enabled: boolean) => call<void>('integration_set', { enabled }),
  filesRemoveOriginals: (id: string, token: number, op: number) => call<T.Removed>('files_remove_originals', { id, token, op }),
  packageCreate: (
    pkg: {
      source: number | null
      vault: string | null
      nodes: string[]
      output: number
      password: string
      keyfile: number | null
      strength: T.Strength
      compression: 'none' | 'zstd'
      single_file: boolean
      volume_mb: number | null
    },
    op: number,
    auth: T.Auth | null
  ) => call<{ path: string; files: number; skipped: string[] }>('package_create', { package: pkg, op, auth }),

  backupNow: (id: string, dest: number, incremental: boolean, op: number) => call<string>('backup_now', { id, dest, incremental, op }),
  backupPlanSet: (id: string, folder: number | null, everyHours: number, keep: number) =>
    call<void>('backup_plan_set', { id, folder, everyHours, keep }),
  backupRunDue: () => call<{ vault: string; error: string | null }[]>('backup_run_due'),
  backupList: (token: number) => call<{ path: string; created: number }[]>('backup_list', { token }),
  backupInspect: (token: number, credential: T.Credential, deep: boolean, op: number) =>
    call<T.Preview>('backup_inspect', { token, credential, deep, op }),
  updateCheck: (automatic: boolean) => call<T.UpdateStatus | null>('update_check', { automatic }),
  updateInstall: (op: number) => call<void>('update_install', { op }),

  backupRestore: (token: number, credential: T.Credential, folder: number | null, name: string, op: number) =>
    call<string>('backup_restore', { token, credential, folder, name, op }),
}
