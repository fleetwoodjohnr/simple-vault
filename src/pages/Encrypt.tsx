// "File Encryption": make and open portable packages. Needs no vault.

import { useEffect, useState } from 'react'
import { FilePlus2, FolderPlus, Lock, PackageOpen, X } from 'lucide-react'
import { api } from '../lib/ipc'
import type { Picked, Strength } from '../lib/types'
import { Btn, Field, IconBtn, Switch, inputCls } from '../ui'
import { Card, KeyfilePicker, NewPassword, Page, StrengthPicker } from '../app/shared'
import { authIfAsked, run, runOp, set, toast, useApp } from '../app/store'

export function Encrypt() {
  const dropped = useApp((s) => s.dropped)
  const request = useApp((s) => s.request)
  const vault = useApp((s) => s.vault)
  const nodes = useApp((s) => s.nodes)
  /** Either picked files, or files taken from the open vault. */
  const [sources, setSources] = useState<Picked[]>([])
  const [fromVault, setFromVault] = useState<string[]>([])
  const [password, setPassword] = useState('')
  const [formKey, setFormKey] = useState(0)
  const [strength, setStrength] = useState<Strength>({ profile: 'strong' })
  const [keyfile, setKeyfile] = useState<Picked | null>(null)
  const [compress, setCompress] = useState(true)
  const [volume, setVolume] = useState(0)

  useEffect(() => {
    if (!dropped) return
    set({ dropped: null })
    setFromVault([])
    setSources([dropped])
  }, [dropped?.token])
  useEffect(() => {
    if (!request?.startsWith('vault:')) return
    set({ request: null })
    setSources([])
    setFromVault(request.slice(6).split(','))
  }, [request])

  const add = (kind: 'files' | 'folder') =>
    run(async () => {
      const p = await api.pick(kind, 'Choose what to encrypt')
      if (!p) return
      setFromVault([])
      // One selection at a time: the backend hands out one token per dialog.
      setSources([p])
    })

  const names = fromVault.length ? fromVault.map((id) => nodes.find((n) => n.id === id)?.name ?? '') : sources.flatMap((s) => s.names)
  const single = !fromVault.length && sources.length === 1 && sources[0].names.length === 1 && !sources[0].folder

  const create = () =>
    run(async () => {
      const base = (names[0] ?? 'package').replace(/\.[^.]*$/, '')
      const output = await api.pick('save', 'Save the encrypted package', 'package', `${base}.${single ? 'svfile' : 'svpack'}`)
      if (!output) return
      const auth = fromVault.length ? await authIfAsked('Package files') : null
      if (auth === undefined) return
      const made = await runOp('Creating and verifying', (op) =>
        api.packageCreate(
          {
            source: sources[0]?.token ?? null,
            vault: fromVault.length ? vault : null,
            nodes: fromVault,
            output: output.token,
            password,
            keyfile: keyfile?.token ?? null,
            strength,
            compression: compress ? 'zstd' : 'none',
            single_file: single,
            volume_mb: volume || null,
          },
          op,
          auth
        )
      )
      if (!made) return
      toast(`Created and verified ${made.path} (${made.files} file${made.files === 1 ? '' : 's'}). The originals are unchanged.`, 'success')
      if (made.skipped.length) toast(`Not included: ${made.skipped.slice(0, 3).join(', ')}`, 'error')
      setSources([])
      setFromVault([])
      setPassword('')
      setKeyfile(null)
      setFormKey(formKey + 1)
    })

  return (
    <Page
      title="File Encryption"
      subtitle="Password-protected packages you can move to another computer. Open them with Simple Vault or the free Simple Vault Reader."
      actions={
        <Btn onClick={() => run(async () => set({ pkg: await api.pick('open', 'Open a package', 'package') }))}>
          <PackageOpen className="size-3.5" /> Open a package…
        </Btn>
      }
    >
      <div className="mx-auto max-w-xl space-y-3">
        <Card title="1. What to encrypt">
          {names.length === 0 ? (
            <p className="mb-2 text-[12.5px] text-text-3">Drop files or a folder on the window, choose them here, or select files in a vault.</p>
          ) : (
            <ul className="mb-2 max-h-32 overflow-y-auto">
              {names.map((n, i) => (
                <li key={i} className="flex items-center gap-2 text-[13px]">
                  <Lock className="size-3 text-text-3" /> <span className="truncate">{n}</span>
                </li>
              ))}
            </ul>
          )}
          <div className="flex gap-2">
            <Btn size="sm" onClick={() => add('files')}>
              <FilePlus2 className="size-3.5" /> Files…
            </Btn>
            <Btn size="sm" onClick={() => add('folder')}>
              <FolderPlus className="size-3.5" /> Folder…
            </Btn>
            {names.length > 0 && (
              <IconBtn
                label="Clear selection"
                size="sm"
                onClick={() => {
                  setSources([])
                  setFromVault([])
                }}
              >
                <X className="size-3.5" />
              </IconBtn>
            )}
          </div>
        </Card>
        <Card title="2. Password">
          <div className="space-y-3">
            <p className="text-[12px] text-text-3">Use a different password from your vault: whoever receives the package needs this one. It cannot be recovered.</p>
            <NewPassword key={formKey} label="Package password" onValid={setPassword} />
            <KeyfilePicker value={keyfile} onChange={setKeyfile} allowNew />
          </div>
        </Card>
        <Card title="3. Protection">
          <StrengthPicker value={strength} onChange={setStrength} />
          <label className="mt-3 flex items-center gap-2 text-[12.5px]">
            <Switch label="Compress" checked={compress} onChange={setCompress} /> Compress (smaller, but the size hints at how repetitive the contents are)
          </label>
          <div className="mt-2">
            <Field label="Split into volumes of (MB, 0 = one file)">
              <input aria-label="Volume size in megabytes" type="number" min={0} className={inputCls} value={volume} onChange={(e) => setVolume(Math.max(0, Math.trunc(Number(e.target.value)) || 0))} />
            </Field>
          </div>
        </Card>
        <Btn variant="primary" className="w-full" disabled={!password || !names.length} onClick={create}>
          Create encrypted package…
        </Btn>
      </div>
    </Page>
  )
}
