// Opening a portable package. Used by Simple Vault and by Simple Vault Reader; it needs no
// vault, and nothing inside is readable (not even names) before the password is accepted.

import { useEffect, useMemo, useState } from 'react'
import { ChevronRight, Download, File, Folder, KeyRound, PackageOpen, Plus, ShieldCheck, Trash2, X } from 'lucide-react'
import { api, errorMessage } from '../lib/ipc'
import { bytes, date, kdfText, plural } from '../lib/format'
import type { OpenedPackage, PackageEntry, PackagePeek, Picked } from '../lib/types'
import { Btn, Field, IconBtn, Modal, cx } from '../ui'
import { Card, KeyfilePicker, NewPassword, PasswordInput } from '../app/shared'
import { confirm, run, runOp, toast } from '../app/store'
import { Preview, canPreview } from './Preview'

interface Child {
  name: string
  path: string
  entry: PackageEntry | null
  dir: boolean
}

/** The direct children of `folder` ('' is the top), inventing folders the index does not list. */
export function children(entries: PackageEntry[], folder: string): Child[] {
  const prefix = folder ? `${folder}/` : ''
  const out = new Map<string, Child>()
  for (const entry of entries) {
    if (!entry.path.startsWith(prefix)) continue
    const rest = entry.path.slice(prefix.length)
    const name = rest.split('/')[0]
    if (!name) continue
    const direct = rest === name
    const dir = !direct || entry.dir
    const known = out.get(name)
    if (!known || direct) out.set(name, { name, path: prefix + name, entry: direct ? entry : (known?.entry ?? null), dir })
  }
  return [...out.values()].sort((a, b) => Number(b.dir) - Number(a.dir) || a.name.localeCompare(b.name))
}

/** Every entry at or below the chosen paths. */
export const under = (entries: PackageEntry[], paths: string[]) =>
  entries.filter((e) => paths.some((p) => e.path === p || e.path.startsWith(`${p}/`))).map((e) => e.index)

export function PackageView({ picked, onClose, readOnly }: { picked: Picked; onClose?: () => void; readOnly?: boolean }) {
  const [peek, setPeek] = useState<PackagePeek | null>(null)
  const [error, setError] = useState('')
  const [password, setPassword] = useState('')
  const [keyfile, setKeyfile] = useState<Picked | null>(null)
  const [busy, setBusy] = useState(false)
  const [opened, setOpened] = useState<OpenedPackage | null>(null)

  useEffect(() => {
    api.packagePeek(picked.token).then(setPeek, (e) => setError(errorMessage(e)))
  }, [picked.token])
  useEffect(() => () => void (opened && api.packageClose(opened.handle)), [opened?.handle])

  const open = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      setOpened(await api.packageOpen(picked.token, password, keyfile?.token ?? null))
      setPassword('')
    } catch (err) {
      setError(errorMessage(err))
    }
    setBusy(false)
  }

  if (opened) return <Browser name={picked.names[0]} pkg={opened} onChange={setOpened} onClose={onClose} readOnly={readOnly} />

  return (
    <div className="flex h-full items-center justify-center overflow-y-auto p-6">
      <div className="w-full max-w-sm">
        <div className="mb-3 flex flex-col items-center gap-1.5 text-center">
          <PackageOpen className="size-10 text-accent" />
          <h1 className="max-w-full break-all text-[16px] font-semibold">{picked.names[0]}</h1>
          {peek?.kdf && (
            <p className="text-[11.5px] text-text-3">
              {peek.cipher} · {kdfText(peek.kdf)}
            </p>
          )}
        </div>
        <Card>
          <form onSubmit={open} className="space-y-3">
            <Field label="Package password">
              <PasswordInput label="Package password" value={password} onChange={setPassword} autoFocus />
            </Field>
            {peek?.keyfile && <KeyfilePicker value={keyfile} onChange={setKeyfile} />}
            {error && (
              <p role="alert" className="text-[12.5px] text-danger">
                {error}
              </p>
            )}
            <Btn variant="primary" type="submit" className="w-full" disabled={busy || !password || !peek || (peek.keyfile && !keyfile)}>
              {busy ? 'Opening…' : 'Open'}
            </Btn>
            {onClose && (
              <Btn variant="ghost" className="w-full" onClick={onClose}>
                Cancel
              </Btn>
            )}
          </form>
        </Card>
      </div>
    </div>
  )
}

function Browser({ name, pkg, onChange, onClose, readOnly }: { name: string; pkg: OpenedPackage; onChange: (p: OpenedPackage) => void; onClose?: () => void; readOnly?: boolean }) {
  const [folder, setFolder] = useState('')
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [preview, setPreview] = useState<PackageEntry | null>(null)
  const [passwordOpen, setPasswordOpen] = useState(false)
  const [newPassword, setNewPassword] = useState('')
  const [keyfile, setKeyfile] = useState<Picked | null>(null)
  const list = useMemo(() => children(pkg.entries, folder), [pkg.entries, folder])
  const crumbs = folder ? folder.split('/') : []
  const files = pkg.entries.filter((e) => !e.dir)

  const go = (to: string) => {
    setFolder(to)
    setSelected(new Set())
  }
  const toggle = (path: string) => {
    const next = new Set(selected)
    if (!next.delete(path)) next.add(path)
    setSelected(next)
  }
  const extract = async (indices: number[] | null) => {
    const dest = await api.pick('folder', 'Extract into')
    if (!dest) return
    const n = await runOp('Extracting', (op) => api.packageExtract(pkg.handle, indices, dest.token, op))
    if (n !== undefined) toast(`Extracted ${plural(n, 'file')} to ${dest.paths[0]}`, 'success')
  }

  return (
    <div className="flex h-full flex-col">
      <header className="flex flex-wrap items-center gap-2 border-b border-border px-4 py-3">
        <div className="min-w-0 flex-1">
          <h1 className="truncate text-[15px] font-semibold">{name}</h1>
          <p className="text-[11.5px] text-text-3">
            {plural(files.length, 'file')} · {bytes(files.reduce((n, e) => n + e.size, 0))} · {pkg.cipher}
            {pkg.compressed ? ' · compressed' : ''}
          </p>
        </div>
        <Btn variant="primary" onClick={() => run(() => extract(selected.size ? under(pkg.entries, [...selected]) : null))}>
          <Download className="size-3.5" /> {selected.size ? `Extract ${selected.size} selected` : 'Extract all'}
        </Btn>
        <Btn
          onClick={() =>
            run(async () => {
              const n = await runOp('Verifying', (op) => api.packageVerify(pkg.handle, op))
              if (n !== undefined) toast(`All ${n} files are intact`, 'success')
            })
          }
        >
          <ShieldCheck className="size-3.5" /> Verify
        </Btn>
        {!readOnly && (
          <>
            <IconBtn
              label="Add files"
              onClick={() =>
                run(async () => {
                  const add = await api.pick('files', 'Add to the package')
                  const next = add && (await runOp('Rewriting the package', (op) => api.packageEdit(pkg.handle, [], add.token, op)))
                  if (next) onChange(next)
                })
              }
            >
              <Plus className="size-4" />
            </IconBtn>
            <IconBtn
              label="Remove selected from the package"
              disabled={!selected.size}
              onClick={() =>
                run(async () => {
                  if (!(await confirm('Remove from the package?', 'The package is rewritten without the selected files.', 'Remove', true))) return
                  const next = await runOp('Rewriting the package', (op) => api.packageEdit(pkg.handle, under(pkg.entries, [...selected]), null, op))
                  if (next) {
                    onChange(next)
                    setSelected(new Set())
                  }
                })
              }
            >
              <Trash2 className="size-4" />
            </IconBtn>
            <IconBtn label="Change package password" onClick={() => setPasswordOpen(true)}>
              <KeyRound className="size-4" />
            </IconBtn>
          </>
        )}
        {onClose && (
          <Btn variant="ghost" onClick={onClose}>
            <X className="size-3.5" /> Close
          </Btn>
        )}
      </header>
      <nav aria-label="Folder" className="flex flex-wrap items-center gap-1 px-4 py-2 text-[12.5px]">
        <button className="rounded px-1 hover:bg-hover" onClick={() => go('')}>
          Package
        </button>
        {crumbs.map((c, i) => (
          <span key={i} className="flex items-center gap-1">
            <ChevronRight className="size-3 text-text-3" />
            <button className="rounded px-1 hover:bg-hover" onClick={() => go(crumbs.slice(0, i + 1).join('/'))}>
              {c}
            </button>
          </span>
        ))}
      </nav>
      <ul className="min-h-0 flex-1 overflow-y-auto px-2 pb-4">
        {list.map((c) => (
          <li key={c.path} className={cx('flex items-center gap-2.5 rounded-lg px-2 py-1.5', selected.has(c.path) ? 'bg-accent-soft' : 'hover:bg-hover')}>
            <input type="checkbox" aria-label={`Select ${c.name}`} checked={selected.has(c.path)} onChange={() => toggle(c.path)} />
            {c.dir ? <Folder className="size-4 shrink-0 text-accent" /> : <File className="size-4 shrink-0 text-text-3" />}
            <button
              className="min-w-0 flex-1 truncate text-left text-[13px]"
              onClick={() => (c.dir ? go(c.path) : c.entry && (canPreview(c.name) ? setPreview(c.entry) : toggle(c.path)))}
            >
              {c.name}
            </button>
            {c.entry && !c.dir && <span className="text-[11.5px] text-text-3">{bytes(c.entry.size)}</span>}
            {c.entry && <span className="hidden w-24 text-right text-[11.5px] text-text-3 sm:block">{date(c.entry.mtime)}</span>}
          </li>
        ))}
      </ul>
      <Modal open={!!preview} onOpenChange={(o) => !o && setPreview(null)} title={preview?.path ?? ''} width={760}>
        {preview && <Preview name={preview.path} load={() => api.packagePreview(pkg.handle, preview.index)} />}
      </Modal>
      <Modal
        open={passwordOpen}
        onOpenChange={setPasswordOpen}
        title="Change package password"
        description="Copies already shared keep the old password."
        footer={
          <Btn
            variant="primary"
            disabled={!newPassword}
            onClick={() =>
              run(async () => {
                onChange(await api.packageChangePassword(pkg.handle, newPassword, keyfile?.token ?? null))
                setPasswordOpen(false)
                toast('Package password changed', 'success')
              })
            }
          >
            Change password
          </Btn>
        }
      >
        <div className="space-y-3">
          <NewPassword label="New password" onValid={setNewPassword} />
          <KeyfilePicker value={keyfile} onChange={setKeyfile} allowNew={false} />
        </div>
      </Modal>
    </div>
  )
}
