// Keeping a vault in a WebDAV folder or S3 bucket, and fetching it onto another computer.

import { useEffect, useState } from 'react'
import { api } from '../lib/ipc'
import type { Picked, RemoteInfo, RemoteInput } from '../lib/types'
import { Btn, Field, Modal, Segmented, inputCls } from '../ui'
import { Card, KeyfilePicker, PasswordInput, Row } from '../app/shared'
import { askAuth, go, mutate, refresh, run, runOp, selectVault, set, toast } from '../app/store'

const EMPTY: RemoteInput = { kind: 'webdav', url: '', username: '', secret: '', region: '' }

function RemoteFields({ value, onChange, saved }: { value: RemoteInput; onChange: (r: RemoteInput) => void; saved?: boolean }) {
  const s3 = value.kind === 's3'
  const text = (key: 'url' | 'username' | 'region', label: string, placeholder?: string) => (
    <Field label={label}>
      <input aria-label={label} className={inputCls} value={value[key]} placeholder={placeholder} spellCheck={false} autoComplete="off" onChange={(e) => onChange({ ...value, [key]: e.target.value })} />
    </Field>
  )
  return (
    <>
      <Segmented
        label="Kind of storage"
        value={value.kind}
        options={[
          { value: 'webdav', label: 'WebDAV' },
          { value: 's3', label: 'S3' },
        ]}
        onChange={(kind) => onChange({ ...value, kind })}
      />
      {text('url', 'Folder address', s3 ? 'https://endpoint/bucket/folder' : 'https://server/dav/vault')}
      {text('username', s3 ? 'Access key ID' : 'User name')}
      <Field label={s3 ? 'Secret access key' : 'Password for the server'} hint={saved ? 'Leave empty to keep the saved one.' : undefined}>
        <PasswordInput label={s3 ? 'Secret access key' : 'Password for the server'} value={value.secret} onChange={(secret) => onChange({ ...value, secret })} />
      </Field>
      {s3 && text('region', 'Region', 'us-east-1')}
    </>
  )
}

/** The Security Center card. */
export function Sync({ vault }: { vault: string }) {
  const [remote, setRemote] = useState<RemoteInfo | null>(null)
  const [editing, setEditing] = useState<RemoteInput | null>(null)
  const load = () => run(async () => setRemote(await api.syncGet(vault)))
  useEffect(() => void load(), [vault])

  const store = async (value: RemoteInput | null) => {
    const auth = await askAuth(value ? 'Change where this vault is copied' : 'Turn sync off')
    if (!auth) return
    const ok = await mutate(async () => (await api.syncSet(vault, value, auth), true))
    if (!ok) return
    setEditing(null)
    await load()
  }
  const now = async () => {
    const report = await runOp('Syncing', (op) => api.syncNow(vault, op))
    if (!report) return
    await refresh()
    toast(`Synced: ${report.uploaded} file(s) sent, ${report.downloaded} received.`, 'success')
    if (report.incomplete) toast(`${report.incomplete} change(s) from another computer are not complete yet. Sync again later.`, 'error')
  }

  return (
    <Card title="Sync">
      <Row
        title={remote ? `${remote.kind === 's3' ? 'S3' : 'WebDAV'}: ${remote.url}` : 'Not synced'}
        hint={remote ? 'Sync now sends and receives changes. Only encrypted data leaves this computer.' : 'Keep an encrypted copy on a WebDAV server or in S3 storage, shared between your computers. A folder synced by another program works without this.'}
      >
        {remote && (
          <>
            <Btn size="sm" onClick={() => run(now)}>
              Sync now
            </Btn>
            <Btn size="sm" variant="ghost" onClick={() => run(() => store(null))}>
              Turn off
            </Btn>
          </>
        )}
        <Btn size="sm" variant={remote ? 'ghost' : undefined} onClick={() => setEditing(remote ? { ...remote, secret: '' } : EMPTY)}>
          {remote ? 'Change…' : 'Set up…'}
        </Btn>
      </Row>
      <p className="text-[12px] text-text-3">Experimental: not yet tried against a real WebDAV or S3 server. Keep backups.</p>
      {editing && (
        <Modal open onOpenChange={(o) => !o && setEditing(null)} title="Sync this vault" width={460}>
          <form
            className="space-y-3 pb-2"
            onSubmit={(e) => {
              e.preventDefault()
              void run(() => store(editing))
            }}
          >
            <p className="text-[12.5px] leading-relaxed text-text-2">Use a folder that holds nothing else. The server sees file names, sizes and times, never contents. The server password is kept inside the encrypted vault.</p>
            <RemoteFields value={editing} onChange={setEditing} saved={!!remote} />
            <div className="flex justify-end gap-2 pt-1">
              <Btn variant="ghost" type="button" onClick={() => setEditing(null)}>
                Cancel
              </Btn>
              <Btn variant="primary" type="submit" disabled={!editing.url.trim()}>
                Save
              </Btn>
            </div>
          </form>
        </Modal>
      )}
    </Card>
  )
}

/** Sets up a vault on a computer that does not have it yet. */
export function DownloadVault() {
  const [remote, setRemote] = useState(EMPTY)
  const [name, setName] = useState('')
  const [password, setPassword] = useState('')
  const [keyfile, setKeyfile] = useState<Picked | null>(null)
  const close = () => set({ dialog: null })
  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    const id = await runOp('Downloading', (op) => api.syncDownload({ remote, name, folder: null, password, keyfile: keyfile?.token ?? null }, op))
    if (!id) return
    close()
    await selectVault(id)
    go('dashboard')
    toast('Downloaded. Unlock it with its master password.', 'success')
  }
  return (
    <Modal open onOpenChange={(o) => !o && close()} title="Download a synced vault" width={460}>
      <form className="space-y-3 pb-2" onSubmit={(e) => void run(() => submit(e))}>
        <RemoteFields value={remote} onChange={setRemote} />
        <Field label="Name on this computer">
          <input aria-label="Name on this computer" className={inputCls} value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="Master password of the vault">
          <PasswordInput label="Master password of the vault" value={password} onChange={setPassword} />
        </Field>
        <KeyfilePicker value={keyfile} onChange={setKeyfile} />
        <div className="flex justify-end gap-2 pt-1">
          <Btn variant="ghost" type="button" onClick={close}>
            Cancel
          </Btn>
          <Btn variant="primary" type="submit" disabled={!remote.url.trim() || !name.trim() || !password}>
            Download
          </Btn>
        </div>
      </form>
    </Modal>
  )
}
