// Import from other password managers, and export.

import { useState } from 'react'
import { api } from '../lib/ipc'
import { plural } from '../lib/format'
import type { ExportFormat, ImportPreview, Imported, ImportSource, Picked, Strength, Target } from '../lib/types'
import { Btn, Field, Modal, Segmented, cx, inputCls } from '../ui'
import { KeyfilePicker, NewPassword, PasswordInput, StrengthPicker } from './shared'
import { askAuth, refresh, run, runOp, set, toast, useApp } from './store'

const close = () => set({ dialog: null })

const TARGETS: [Target, string][] = [
  ['title', 'Name'],
  ['username', 'Username'],
  ['password', 'Password'],
  ['url', 'Website'],
  ['notes', 'Notes'],
  ['totp', 'One-time code'],
  ['category', 'Category'],
  ['tags', 'Tags'],
  ['favorite', 'Favorite'],
  ['type', 'Record type'],
  ['fields', 'Several “name: value” lines'],
  ['field', 'Custom field'],
  ['secret', 'Hidden custom field'],
  ['skip', 'Do not import'],
]

const MATCH = { new: '', identical: 'Already here', differs: 'Differs from yours' }

export function Import() {
  const vault = useApp((s) => s.vault)!
  const [file, setFile] = useState<Picked | null>(null)
  const [password, setPassword] = useState('')
  const [keyfile, setKeyfile] = useState<Picked | null>(null)
  const [mapping, setMapping] = useState<Target[] | null>(null)
  const [preview, setPreview] = useState<ImportPreview | null>(null)
  const [leaveOut, setLeaveOut] = useState<number[]>([])
  const [duplicates, setDuplicates] = useState<'skip' | 'update' | 'keep-all'>('skip')
  const [report, setReport] = useState<Imported | null>(null)
  const [busy, setBusy] = useState(false)
  const kdbx = !!file?.names[0].toLowerCase().endsWith('.kdbx')

  const source = (columns: Target[] | null): ImportSource => ({
    file: file!.token,
    password: kdbx && password ? password : null,
    keyfile: kdbx ? (keyfile?.token ?? null) : null,
    mapping: columns,
  })
  const work = async (action: () => Promise<void>) => {
    setBusy(true)
    await run(action)
    setBusy(false)
  }
  const read = (columns: Target[] | null) =>
    work(async () => {
      setMapping(columns)
      setPreview(await api.importPreview(vault, source(columns)))
      setLeaveOut([])
    })
  const choose = () =>
    run(async () => {
      const picked = await api.pick('open', 'Choose the export to import', 'import')
      if (!picked) return
      setFile(picked)
      setPreview(null)
      setMapping(null)
    })
  const apply = () =>
    work(async () => {
      setReport(await api.importApply(vault, source(mapping), duplicates, leaveOut))
      setPassword('')
      await run(refresh)
    })

  const chosen = preview ? preview.rows.length - leaveOut.length : 0
  return (
    <Modal
      open
      onOpenChange={close}
      title="Import records"
      description="From Bitwarden, KeePass, KeePassXC, 1Password, LastPass, Dashlane, Chrome, Edge, Firefox, Apple Passwords, or any CSV or JSON."
      width={640}
      footer={
        report ? (
          <Btn variant="primary" onClick={close}>
            Done
          </Btn>
        ) : (
          <>
            <Btn variant="ghost" onClick={close}>
              Cancel
            </Btn>
            {preview ? (
              <Btn variant="primary" disabled={busy || !chosen} onClick={apply}>
                Import {plural(chosen, 'record')}
              </Btn>
            ) : (
              <Btn variant="primary" disabled={busy || !file} onClick={() => read(null)}>
                Preview
              </Btn>
            )}
          </>
        )
      }
    >
      {report ? (
        <div className="space-y-2 text-[13px]" role="status">
          <p>
            Added {report.added}, updated {report.updated}, skipped {report.skipped}
            {report.attachments > 0 && `, with ${plural(report.attachments, 'attachment')}`}.
          </p>
          {report.warnings.map((w) => (
            <p key={w} className="text-warning">
              {w}
            </p>
          ))}
          <p className="text-text-2">If the file you imported is not encrypted, delete it now (and empty your recycle bin). It still holds your passwords in the clear.</p>
        </div>
      ) : (
        <div className="space-y-3">
          <div className="flex items-center gap-2">
            <Btn onClick={choose}>Choose file…</Btn>
            <span className="truncate text-[12px] text-text-2" title={file?.paths[0]}>
              {file?.names[0]}
              {preview && ` — ${preview.format}`}
            </span>
          </div>
          {kdbx && !preview && (
            <>
              <Field label="Database password">
                <PasswordInput label="Database password" value={password} onChange={setPassword} />
              </Field>
              <KeyfilePicker value={keyfile} onChange={setKeyfile} />
            </>
          )}
          {preview && (
            <>
              {preview.columns.length > 0 && (
                <details>
                  <summary className="cursor-pointer text-[12.5px] font-medium">Columns ({preview.columns.length})</summary>
                  <div className="mt-2 grid grid-cols-2 gap-x-3 gap-y-1.5">
                    {preview.columns.map((c, i) => (
                      <label key={i} className="flex items-center gap-2 text-[12px]">
                        <span className="w-28 shrink-0 truncate text-text-2" title={c.name}>
                          {c.name}
                        </span>
                        <select
                          aria-label={`Column ${c.name}`}
                          className={inputCls}
                          value={c.target}
                          onChange={(e) => read(preview.columns.map((x, j) => (j === i ? (e.target.value as Target) : x.target)))}
                        >
                          {TARGETS.map(([v, label]) => (
                            <option key={v} value={v}>
                              {label}
                            </option>
                          ))}
                        </select>
                      </label>
                    ))}
                  </div>
                </details>
              )}
              {preview.warnings.map((w) => (
                <p key={w} className="text-[12px] text-warning">
                  {w}
                </p>
              ))}
              <ul className="max-h-56 overflow-y-auto rounded-lg border border-border" aria-label="Records to import">
                {preview.rows.map((r, i) => (
                  <li key={i} className="flex items-center gap-2 border-b border-border px-2.5 py-1 text-[12.5px] last:border-0">
                    <input
                      type="checkbox"
                      aria-label={`Import ${r.title}`}
                      checked={!leaveOut.includes(i)}
                      onChange={() => setLeaveOut(leaveOut.includes(i) ? leaveOut.filter((x) => x !== i) : [...leaveOut, i])}
                    />
                    <span className="min-w-0 flex-1 truncate">{r.title}</span>
                    <span className="max-w-40 truncate text-text-3">{r.username}</span>
                    <span className={cx('w-28 text-right text-[11px]', r.matched === 'differs' ? 'text-warning' : 'text-text-3')}>{MATCH[r.matched]}</span>
                  </li>
                ))}
              </ul>
              <div>
                <p className="mb-1 text-[12px] text-text-2">Records you already have</p>
                <Segmented
                  label="Records you already have"
                  value={duplicates}
                  onChange={setDuplicates}
                  options={[
                    { value: 'skip', label: 'Skip identical', title: 'Records that differ are added next to yours' },
                    { value: 'update', label: 'Update mine', title: 'Replaced passwords are kept in the record history' },
                    { value: 'keep-all', label: 'Add everything' },
                  ]}
                />
              </div>
            </>
          )}
        </div>
      )}
    </Modal>
  )
}

const FORMATS: Record<ExportFormat, { label: string; about: string; plain?: boolean }> = {
  package: { label: 'Encrypted', about: 'A password-protected Simple Vault file with everything, including attachments and history.' },
  kdbx: { label: 'KeePass', about: 'An encrypted KDBX database for KeePass, KeePassXC and compatible apps. Password history is not included.' },
  json: { label: 'JSON', about: 'Everything, readable by anyone who gets the file.', plain: true },
  csv: { label: 'CSV', about: 'For spreadsheets and other apps. No attachments or history; readable by anyone who gets the file.', plain: true },
}

export function Export({ items }: { items?: string[] }) {
  const vault = useApp((s) => s.vault)!
  const [format, setFormat] = useState<ExportFormat>('package')
  const [password, setPassword] = useState('')
  const [strength, setStrength] = useState<Strength>({ profile: 'strong' })
  const [understood, setUnderstood] = useState(false)
  const { about, plain } = FORMATS[format]
  const ready = plain ? understood : password.length >= 8

  const save = () =>
    run(async () => {
      const ext = format === 'package' ? 'svfile' : format
      const dest = await api.pick('save', 'Export records', undefined, `passwords.${ext}`)
      if (!dest) return
      const auth = await askAuth('Confirm your master password to export')
      if (!auth) return
      const path = await runOp('Exporting', () => api.exportRecords(vault, { items: items ?? null, format, dest: dest.token, password: plain ? '' : password, strength }, auth))
      if (path) {
        toast(`Exported to ${path}`, 'success')
        close()
      }
    })

  return (
    <Modal
      open
      onOpenChange={close}
      title={items ? `Export ${plural(items.length, 'record')}` : 'Export all records'}
      width={520}
      footer={
        <>
          <Btn variant="ghost" onClick={close}>
            Cancel
          </Btn>
          <Btn variant={plain ? 'danger' : 'primary'} disabled={!ready} onClick={save}>
            Export…
          </Btn>
        </>
      }
    >
      <div className="space-y-3">
        <Segmented
          label="Export format"
          value={format}
          onChange={(f) => {
            setFormat(f)
            setUnderstood(false)
          }}
          options={(Object.keys(FORMATS) as ExportFormat[]).map((f) => ({ value: f, label: FORMATS[f].label }))}
        />
        <p className="text-[12.5px] leading-relaxed text-text-2">{about}</p>
        {plain ? (
          <label className="flex items-start gap-2 text-[12.5px] text-danger">
            <input type="checkbox" className="mt-0.5" checked={understood} onChange={(e) => setUnderstood(e.target.checked)} />
            I understand this file is not encrypted: it will contain my passwords in the clear.
          </label>
        ) : (
          <>
            <NewPassword key={format} label="Export password" onValid={setPassword} />
            {format === 'package' && <StrengthPicker value={strength} onChange={setStrength} />}
          </>
        )}
      </div>
    </Modal>
  )
}
