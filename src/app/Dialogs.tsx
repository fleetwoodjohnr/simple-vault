import { useEffect, useMemo, useState } from 'react'
import { Copy, RefreshCw } from 'lucide-react'
import { api, errorMessage } from '../lib/ipc'
import { bytes, dateTime, eta, plural } from '../lib/format'
import type { Credential, NodeInfo, Picked, Preview, Recipe, Strength, Summary } from '../lib/types'
import { Btn, Field, IconBtn, Kbd, Modal, Slider, Segmented, Switch, cx, inputCls } from '../ui'
import { allCommands, available, formatShortcut, runCommand, shortcutFor } from './commands'
import { Export, Import } from './Exchange'
import { Help, Setup } from './Help'
import { DownloadVault } from '../pages/Sync'
import { Card, KeyfilePicker, NewPassword, PasswordInput, Row, StrengthPicker } from './shared'
import { copied, get, go, refresh, run, runOp, selectVault, set, toast, useApp } from './store'

const close = () => set({ dialog: null })

export function Dialogs() {
  const dialog = useApp((s) => s.dialog)
  return (
    <>
      {dialog?.kind === 'palette' && <Palette />}
      {dialog?.kind === 'shortcuts' && <Shortcuts />}
      {dialog?.kind === 'generator' && <Generator />}
      {dialog?.kind === 'new-vault' && <NewVault />}
      {dialog?.kind === 'sync-download' && <DownloadVault />}
      {dialog?.kind === 'import' && <Import />}
      {dialog?.kind === 'help' && <Help topic={dialog.topic} />}
      {dialog?.kind === 'setup' && <Setup />}
      {dialog?.kind === 'export' && <Export items={dialog.items} />}
      {dialog?.kind === 'restore' && <Restore source={dialog.source} />}
      {dialog?.kind === 'recovery' && <RecoveryKey code={dialog.code} vault={dialog.vault} />}
      <NewPasswordAfterRecovery />
      <AskDialog />
      <ProgressDialog />
      <Toasts />
    </>
  )
}

function Toasts() {
  const toasts = useApp((s) => s.toasts)
  return (
    <div className="pointer-events-none fixed bottom-4 right-4 z-[100] flex w-80 flex-col gap-2" aria-live="polite">
      {toasts.map((t) => (
        <div
          key={t.id}
          className={cx(
            'pointer-events-auto rounded-lg border bg-elev px-3 py-2 text-[12.5px] shadow-[var(--shadow-pop)]',
            t.kind === 'error' ? 'border-danger text-danger' : t.kind === 'success' ? 'border-success' : 'border-border'
          )}
        >
          {t.text}
        </div>
      ))}
    </div>
  )
}

function ProgressDialog() {
  const p = useApp((s) => s.progress)
  if (!p) return null
  const fraction = p.total ? Math.min(1, p.done / p.total) : 0
  return (
    <Modal
      open
      onOpenChange={() => {}}
      title={p.label}
      width={380}
      footer={<Btn onClick={() => run(() => api.cancelOp(p.op))}>Cancel</Btn>}
    >
      <progress aria-label={p.label} className="w-full accent-[var(--accent)]" value={p.total ? fraction : undefined} max={1} />
      <p className="mt-1 text-[12px] text-text-3">
        {p.total ? `${Math.round(fraction * 100)}% of ${bytes(p.total)}` : p.done ? bytes(p.done) : 'Working…'} {eta(p.done, p.total, p.started, Date.now())}
      </p>
    </Modal>
  )
}

function AskDialog() {
  const ask = useApp((s) => s.ask)
  const [text, setText] = useState('')
  const [keyfile, setKeyfile] = useState<Picked | null>(null)
  useEffect(() => {
    setText(ask?.kind === 'text' ? ask.initial : '')
    setKeyfile(null)
  }, [ask])
  if (!ask) return null
  const done = (value: unknown) => {
    set({ ask: null })
    ;(ask.resolve as (v: unknown) => void)(value)
  }
  const cancel = () => done(ask.kind === 'confirm' ? false : null)
  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    if (ask.kind === 'confirm') done(true)
    else if (ask.kind === 'text' && text.trim()) done(text.trim())
    else if (ask.kind === 'auth' && text) done({ password: text, keyfile: keyfile?.token ?? null })
  }
  return (
    <Modal open onOpenChange={(o) => !o && cancel()} title={ask.title} width={400}>
      <form onSubmit={submit} className="space-y-3 pb-2">
        {ask.kind === 'confirm' && <p className="text-[13px] leading-relaxed text-text-2">{ask.body}</p>}
        {ask.kind === 'text' && (
          <Field label={ask.label}>
            {ask.secret ? (
              <PasswordInput label={ask.label} value={text} onChange={setText} autoFocus />
            ) : (
              <input aria-label={ask.label} autoFocus className={inputCls} value={text} onChange={(e) => setText(e.target.value)} />
            )}
          </Field>
        )}
        {ask.kind === 'auth' && (
          <>
            <Field label="Master password">
              <PasswordInput label="Master password" value={text} onChange={setText} autoFocus />
            </Field>
            {ask.keyfile && <KeyfilePicker value={keyfile} onChange={setKeyfile} />}
          </>
        )}
        {ask.kind === 'choose' && (
          <div className="flex flex-col gap-1.5">
            {ask.options.map((o) => (
              <Btn key={o.value} onClick={() => done(o.value)}>
                {o.label}
              </Btn>
            ))}
          </div>
        )}
        <div className="flex justify-end gap-2 pt-1">
          <Btn variant="ghost" onClick={cancel}>
            Cancel
          </Btn>
          {ask.kind !== 'choose' && (
            <Btn type="submit" variant={ask.kind === 'confirm' && ask.danger ? 'danger' : 'primary'}>
              {ask.kind === 'confirm' ? ask.action : 'OK'}
            </Btn>
          )}
        </div>
      </form>
    </Modal>
  )
}

interface Found {
  vault: string
  item?: Summary
  node?: NodeInfo
}

function Palette() {
  const [query, setQuery] = useState('')
  const [found, setFound] = useState<Found[]>([])
  const [index, setIndex] = useState(0)

  useEffect(() => {
    setIndex(0)
    if (!query.trim()) return setFound([])
    const t = setTimeout(
      () =>
        run(async () => {
          const out: Found[] = []
          for (const hit of await api.search(query)) {
            const [items, nodes] = await Promise.all([api.itemsList(hit.vault), api.filesList(hit.vault)])
            for (const id of hit.items) out.push({ vault: hit.vault, item: items.find((i) => i.id === id) })
            for (const id of hit.files) out.push({ vault: hit.vault, node: nodes.find((n) => n.id === id) })
          }
          setFound(out.slice(0, 40))
        }),
      120
    )
    return () => clearTimeout(t)
  }, [query])

  // With nothing typed: favorites, then what was used last, in the vault on screen.
  const items = useApp((s) => s.items)
  const current = useApp((s) => s.vault)
  const quick: Found[] = useMemo(() => {
    const live = items.filter((i) => !i.trashed)
    const favorites = live.filter((i) => i.favorite).sort((a, b) => a.title.localeCompare(b.title))
    const recent = live.filter((i) => !i.favorite && i.accessed).sort((a, b) => b.accessed - a.accessed)
    return [...favorites.slice(0, 8), ...recent.slice(0, 6)].map((item) => ({ vault: current!, item }))
  }, [items, current])
  const typed = !!query.trim()

  const commands = useMemo(() => {
    const q = query.toLowerCase()
    return allCommands()
      .filter((c) => available(c) && c.id !== 'search' && c.label.toLowerCase().includes(q))
      .slice(0, query ? 8 : 20)
  }, [query])

  const vaultName = (id: string) => get().info?.vaults.find((v) => v.id === id)?.name ?? ''

  const open = async (f: Found) => {
    close()
    if (f.vault !== get().vault) await selectVault(f.vault)
    if (f.item) set({ page: 'all', focus: f.item.id })
    else if (f.node) set({ page: 'folders', focus: f.node.id })
  }

  const copyPassword = async (f: Found) => {
    await run(async () => {
      const d = await api.itemDetail(f.vault, f.item!.id)
      const field = d.fields.findIndex((x) => x.kind === 'secret' && !x.empty)
      if (field < 0) return toast('That record has no password')
      copied(await api.itemCopy(f.vault, d.id, field, null), 'Password copied')
      close()
    })
  }

  const rows = [
    ...(typed ? found : quick).map((f) => ({
      key: `${f.vault}:${f.item?.id ?? f.node?.id}`,
      label: f.item?.title ?? f.node?.name ?? '',
      hint: [!typed && (f.item?.favorite ? 'Favorite' : 'Recent'), f.item?.subtitle ?? (f.node?.dir ? 'Folder' : 'File'), vaultName(f.vault)].filter(Boolean).join(' · '),
      run: () => open(f),
      copy: f.item?.password ? () => copyPassword(f) : undefined,
    })),
    ...commands.map((c) => ({
      key: c.id,
      label: c.label,
      hint: formatShortcut(shortcutFor(c.id)),
      run: () => {
        close()
        return runCommand(c.id)
      },
      copy: undefined,
    })),
  ]

  return (
    <Modal open onOpenChange={close} title="Search" width={560}>
      <input
        aria-label="Search records, files and commands"
        className={inputCls}
        autoFocus
        placeholder="Search records, files and commands — try tag:work or type:card"
        value={query}
        onChange={(e) => setQuery(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown') setIndex(Math.min(rows.length - 1, index + 1))
          else if (e.key === 'ArrowUp') setIndex(Math.max(0, index - 1))
          else if (e.key === 'Enter' && e.shiftKey) void rows[index]?.copy?.()
          else if (e.key === 'Enter') void rows[index]?.run()
          else return
          e.preventDefault()
        }}
      />
      <ul className="mt-2 max-h-80 overflow-y-auto" role="listbox" aria-label="Results">
        {rows.map((r, i) => (
          <li key={r.key} role="option" aria-selected={i === index} className={cx('flex items-center gap-2 rounded-lg px-2.5 py-1.5', i === index && 'bg-accent-soft')} onMouseMove={() => setIndex(i)}>
            <button className="flex min-w-0 flex-1 items-center justify-between gap-3 text-left text-[13px]" onClick={() => r.run()}>
              <span className="truncate">{r.label}</span>
              <span className="shrink-0 text-[11.5px] text-text-3">{r.hint}</span>
            </button>
            {r.copy && (
              <IconBtn label="Copy password" size="sm" onClick={r.copy}>
                <Copy className="size-3.5" />
              </IconBtn>
            )}
          </li>
        ))}
        {!rows.length && <li className="px-2.5 py-3 text-[12.5px] text-text-3">Nothing found in unlocked vaults.</li>}
      </ul>
      <p className="mt-1 text-[11.5px] text-text-3">
        <Kbd>Enter</Kbd> open · <Kbd>Shift+Enter</Kbd> copy password
      </p>
    </Modal>
  )
}

function Shortcuts() {
  return (
    <Modal open onOpenChange={close} title="Keyboard shortcuts" description="Change them in Settings.">
      {allCommands()
        .filter((c) => shortcutFor(c.id))
        .map((c) => (
          <Row key={c.id} title={c.label}>
            <Kbd>{formatShortcut(shortcutFor(c.id))}</Kbd>
          </Row>
        ))}
    </Modal>
  )
}

type Mode = Recipe['mode']
export const DEFAULTS: { [M in Mode]: Extract<Recipe, { mode: M }> } = {
  password: { mode: 'password', length: 20, lower: true, upper: true, digits: true, symbols: true, custom: '', exclude: '', avoid_ambiguous: true },
  pronounceable: { mode: 'pronounceable', length: 16 },
  passphrase: { mode: 'passphrase', words: 6, separator: '-', capitalize: false, number: false },
  pin: { mode: 'pin', length: 6 },
  username: { mode: 'username' },
  'recovery-codes': { mode: 'recovery-codes', count: 10 },
}

/** The generator, also embedded in the record editor (`onUse`). */
export function GeneratorBody({ onUse }: { onUse?: (v: string) => void }) {
  const [recipe, setRecipe] = useState<Recipe>(DEFAULTS.password)
  const [count, setCount] = useState(1)
  const [values, setValues] = useState<{ value: string; bits: number }[]>([])
  const [again, setAgain] = useState(0)

  useEffect(() => {
    void run(async () => setValues(await api.passwordGenerate(recipe, count)))
  }, [JSON.stringify(recipe), count, again])

  const range = (label: string, value: number, min: number, max: number, apply: (n: number) => void) => (
    <Slider label={label} value={value} min={min} max={max} onChange={apply} />
  )
  const toggle = (label: string, checked: boolean, apply: (v: boolean) => void) => (
    <label className="flex items-center gap-2 text-[12.5px]">
      <Switch label={label} checked={checked} onChange={apply} /> {label}
    </label>
  )

  return (
    <div className="space-y-3">
      <Segmented<Mode>
        label="Kind"
        value={recipe.mode}
        options={[
          { value: 'password', label: 'Password' },
          { value: 'passphrase', label: 'Passphrase' },
          { value: 'pronounceable', label: 'Pronounceable' },
          { value: 'pin', label: 'PIN' },
          { value: 'username', label: 'Username' },
          { value: 'recovery-codes', label: 'Codes' },
        ]}
        onChange={(m) => setRecipe(DEFAULTS[m])}
      />
      {recipe.mode === 'password' && (
        <>
          {range('Length', recipe.length, 8, 128, (length) => setRecipe({ ...recipe, length }))}
          <div className="grid grid-cols-2 gap-2">
            {toggle('Lowercase', recipe.lower, (lower) => setRecipe({ ...recipe, lower }))}
            {toggle('Uppercase', recipe.upper, (upper) => setRecipe({ ...recipe, upper }))}
            {toggle('Digits', recipe.digits, (digits) => setRecipe({ ...recipe, digits }))}
            {toggle('Symbols', recipe.symbols, (symbols) => setRecipe({ ...recipe, symbols }))}
            {toggle('Avoid look-alikes', recipe.avoid_ambiguous, (avoid_ambiguous) => setRecipe({ ...recipe, avoid_ambiguous }))}
          </div>
          <div className="grid grid-cols-2 gap-2">
            <Field label="Also use">
              <input aria-label="Also use" className={inputCls} value={recipe.custom} onChange={(e) => setRecipe({ ...recipe, custom: e.target.value })} />
            </Field>
            <Field label="Never use">
              <input aria-label="Never use" className={inputCls} value={recipe.exclude} onChange={(e) => setRecipe({ ...recipe, exclude: e.target.value })} />
            </Field>
          </div>
        </>
      )}
      {recipe.mode === 'passphrase' && (
        <>
          {range('Words', recipe.words, 3, 12, (words) => setRecipe({ ...recipe, words }))}
          <div className="flex items-center gap-4">
            <label className="text-[12.5px]">
              Separator <input aria-label="Separator" className={cx(inputCls, '!w-12 text-center')} maxLength={3} value={recipe.separator} onChange={(e) => setRecipe({ ...recipe, separator: e.target.value })} />
            </label>
            {toggle('Capitalize', recipe.capitalize, (capitalize) => setRecipe({ ...recipe, capitalize }))}
            {toggle('Add a number', recipe.number, (number) => setRecipe({ ...recipe, number }))}
          </div>
        </>
      )}
      {recipe.mode === 'pronounceable' && range('Length', recipe.length, 8, 64, (length) => setRecipe({ ...recipe, length }))}
      {recipe.mode === 'pin' && range('Digits', recipe.length, 4, 32, (length) => setRecipe({ ...recipe, length }))}
      {recipe.mode === 'recovery-codes' && range('Codes', recipe.count, 1, 32, (n) => setRecipe({ ...recipe, count: n }))}
      {!onUse && range('How many', count, 1, 20, setCount)}
      <ul className="max-h-52 space-y-1 overflow-y-auto">
        {values.map((v, i) => (
          <li key={i} className="flex items-start gap-2 rounded-lg border border-border bg-panel p-2">
            <code className="select-text min-w-0 flex-1 whitespace-pre-wrap break-all font-mono text-[13px]">{v.value}</code>
            <IconBtn label="Copy" size="sm" onClick={() => run(async () => copied(await api.copyText(v.value)))}>
              <Copy className="size-3.5" />
            </IconBtn>
            {onUse && (
              <Btn size="sm" variant="primary" onClick={() => onUse(v.value)}>
                Use
              </Btn>
            )}
          </li>
        ))}
      </ul>
      <div className="flex items-center justify-between">
        <span className="text-[11.5px] text-text-3">{values[0] ? `About ${Math.round(values[0].bits)} bits of randomness. Made on this computer, sent nowhere.` : ''}</span>
        <Btn size="sm" onClick={() => setAgain(again + 1)}>
          <RefreshCw className="size-3.5" /> New
        </Btn>
      </div>
    </div>
  )
}

function Generator() {
  return (
    <Modal open onOpenChange={close} title="Generate">
      <GeneratorBody />
    </Modal>
  )
}

function NewVault() {
  const info = useApp((s) => s.info)!
  const [name, setName] = useState(info.vaults.length ? 'New vault' : 'My vault')
  const [folder, setFolder] = useState<Picked | null>(null)
  const [password, setPassword] = useState('')
  const [strength, setStrength] = useState<Strength>({ profile: 'strong' })
  const [keyfile, setKeyfile] = useState<Picked | null>(null)
  const [useKeyfile, setUseKeyfile] = useState(false)
  const [recovery, setRecovery] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const create = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      const made = await api.vaultCreate({ name, folder: folder?.token ?? null, password, strength, keyfile: useKeyfile ? (keyfile?.token ?? null) : null, recovery })
      set({ vault: made.id, page: 'dashboard', dialog: made.recovery_code ? { kind: 'recovery', code: made.recovery_code, vault: made.id } : null })
      await run(refresh)
    } catch (err) {
      setError(errorMessage(err))
      setBusy(false)
    }
  }

  return (
    <Modal open onOpenChange={(o) => !o && !busy && close()} title="New vault" width={560}>
      <form onSubmit={create} className="space-y-3 pb-2">
        <Field label="Name">
          <input aria-label="Name" className={inputCls} value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <div>
          <span className="mb-1 block text-[12px] font-medium text-text-2">Location</span>
          <div className="flex items-center gap-2">
            <span className="min-w-0 flex-1 truncate font-mono text-[12px] text-text-3">{folder?.paths[0] ?? info.default_folder}</span>
            <Btn size="sm" onClick={() => run(async () => setFolder((await api.pick('folder', 'Where to keep the vault')) ?? folder))}>
              Change…
            </Btn>
          </div>
          <p className="mt-1 text-[11.5px] text-text-3">An internal, external, USB, network or cloud-synced folder. Only encrypted data is stored there.</p>
        </div>
        <NewPassword label="Master password" onValid={setPassword} />
        <div>
          <span className="mb-1 block text-[12px] font-medium text-text-2">Security profile</span>
          <StrengthPicker value={strength} onChange={setStrength} />
        </div>
        <label className="flex items-center gap-2 text-[12.5px]">
          <Switch label="Require a keyfile as well" checked={useKeyfile} onChange={setUseKeyfile} /> Require a keyfile as well
        </label>
        {useKeyfile && (
          <>
            <KeyfilePicker value={keyfile} onChange={setKeyfile} allowNew />
            <p className="text-[11.5px] text-text-3">Keep the keyfile away from the vault. Without it, only the recovery key can open the vault.</p>
          </>
        )}
        <label className="flex items-center gap-2 text-[12.5px]">
          <Switch label="Make a recovery key" checked={recovery} onChange={setRecovery} /> Make a recovery key (recommended)
        </label>
        {error && (
          <p role="alert" className="text-[12.5px] text-danger">
            {error}
          </p>
        )}
        <div className="flex justify-end gap-2">
          <Btn variant="ghost" onClick={close} disabled={busy}>
            Cancel
          </Btn>
          <Btn type="submit" variant="primary" disabled={busy || !password || !name.trim() || (useKeyfile && !keyfile)}>
            {busy ? 'Creating…' : 'Create vault'}
          </Btn>
        </div>
      </form>
    </Modal>
  )
}

function RecoveryKey({ code, vault }: { code: string; vault: string }) {
  const [typed, setTyped] = useState('')
  const [encrypting, setEncrypting] = useState(false)
  const [copyPassword, setCopyPassword] = useState('')
  const matches = typed.trim().toUpperCase() === code.slice(code.lastIndexOf('-') + 1)
  return (
    <Modal
      open
      onOpenChange={() => {}}
      title="Your recovery key"
      description="It opens this vault if you forget the password. It is shown only now."
      footer={
        <Btn variant="primary" disabled={!matches} onClick={() => set({ dialog: get().info?.vaults.length === 1 ? { kind: 'setup' } : null })}>
          I have stored it
        </Btn>
      }
    >
      <div className="space-y-3">
        <code data-testid="recovery-code" className="select-text block break-all rounded-lg border border-border bg-panel p-3 text-center font-mono text-[15px]">
          {code}
        </code>
        <div className="flex gap-2">
          <Btn size="sm" onClick={() => run(async () => copied(await api.copyText(code)))}>
            Copy
          </Btn>
          <Btn
            size="sm"
            onClick={() =>
              run(async () => {
                const p = await api.pick('save', 'Save the recovery sheet', undefined, 'simple-vault-recovery.txt')
                if (!p) return
                await api.recoverySave(vault, code, p.token)
                toast('Saved. Print it, then delete the file.', 'success')
              })
            }
          >
            Save printable sheet…
          </Btn>
          <Btn size="sm" variant="ghost" onClick={() => setEncrypting(true)}>
            Save encrypted copy…
          </Btn>
        </div>
        {encrypting && (
          <div className="space-y-2 rounded-lg border border-border p-3">
            <p className="text-[12px] text-text-2">A password-protected file holding the sheet. Use a password you will still know if you forget the master password, and keep the file somewhere else.</p>
            <NewPassword label="Password for the copy" onValid={setCopyPassword} />
            <Btn
              size="sm"
              disabled={copyPassword.length < 8}
              onClick={() =>
                run(async () => {
                  const p = await api.pick('save', 'Save the encrypted recovery key', undefined, 'simple-vault-recovery.svfile')
                  if (!p) return
                  await api.recoverySave(vault, code, p.token, copyPassword)
                  setEncrypting(false)
                  toast('Saved the encrypted recovery key.', 'success')
                })
              }
            >
              Save…
            </Btn>
          </div>
        )}
        <Field label="Type the last group of the key to confirm you saved it">
          <input aria-label="Last group of the recovery key" className={cx(inputCls, 'font-mono')} value={typed} onChange={(e) => setTyped(e.target.value)} />
        </Field>
      </div>
    </Modal>
  )
}

function NewPasswordAfterRecovery() {
  const recovered = useApp((s) => s.recovered)
  const [password, setPassword] = useState('')
  if (!recovered) return null
  const done = () => set({ recovered: null })
  return (
    <Modal
      open
      onOpenChange={(o) => !o && done()}
      title="Choose a new master password"
      description="You opened the vault with the recovery key. A new password replaces the forgotten one and any keyfile."
      footer={
        <>
          <Btn variant="ghost" onClick={done}>
            Keep the current password
          </Btn>
          <Btn
            variant="primary"
            disabled={!password}
            onClick={() =>
              run(async () => {
                await api.vaultChangePassword(recovered.vault, null, password, null, null, recovered.code)
                done()
                await refresh()
                toast('Master password changed', 'success')
              })
            }
          >
            Set password
          </Btn>
        </>
      }
    >
      <div className="space-y-3">
        <NewPassword label="New master password" onValid={setPassword} />
      </div>
    </Modal>
  )
}

function Restore({ source: initial }: { source?: Picked }) {
  const [source, setSource] = useState<Picked | null>(initial ?? null)
  const [history, setHistory] = useState<{ path: string; created: number }[]>([])
  const [useRecovery, setUseRecovery] = useState(false)
  const [secret, setSecret] = useState('')
  const [keyfile, setKeyfile] = useState<Picked | null>(null)
  const [preview, setPreview] = useState<Preview | null>(null)
  const [name, setName] = useState('Restored vault')
  const [folder, setFolder] = useState<Picked | null>(null)

  const credential: Credential = useRecovery ? { recovery: secret } : { password: secret, keyfile: keyfile?.token ?? null }

  useEffect(() => setPreview(null), [source?.token, secret, useRecovery])

  const choose = async (kind: 'open' | 'folder') => {
    const p = await api.pick(kind, 'Choose a backup', 'backup')
    if (!p) return
    setSource(p)
    setHistory(kind === 'folder' ? await api.backupList(p.token) : [])
  }

  return (
    <Modal open onOpenChange={close} title="Restore a backup" description="A restore always makes a new vault; it never overwrites one." width={520}>
      <div className="space-y-3 pb-2">
        <div className="flex flex-wrap items-center gap-2">
          <Btn size="sm" onClick={() => run(() => choose('open'))}>
            Backup file…
          </Btn>
          <Btn size="sm" onClick={() => run(() => choose('folder'))}>
            Incremental backup folder…
          </Btn>
          {source && <span className="min-w-0 flex-1 truncate text-[12px] text-text-2">{source.paths[0]}</span>}
        </div>
        {history.length > 0 && (
          <p className="text-[12px] text-text-3">
            {history.length} snapshots; the newest is from {dateTime(history[0].created)}. To restore an older one, choose its .svbm file with “Backup file…”.
          </p>
        )}
        <Field label={useRecovery ? 'Recovery key' : 'Vault password at the time of the backup'}>
          <PasswordInput label={useRecovery ? 'Recovery key' : 'Backup password'} value={secret} onChange={setSecret} />
        </Field>
        <div className="flex flex-wrap items-center gap-3">
          <label className="flex items-center gap-2 text-[12.5px]">
            <Switch label="Use the recovery key" checked={useRecovery} onChange={setUseRecovery} /> Use the recovery key
          </label>
          {!useRecovery && <KeyfilePicker value={keyfile} onChange={setKeyfile} />}
        </div>
        <Btn
          disabled={!source || !secret}
          onClick={() =>
            run(async () => {
              const p = await runOp('Checking the backup', (op) => api.backupInspect(source!.token, credential, true, op))
              if (p) setPreview(p)
            })
          }
        >
          Check and preview
        </Btn>
        {preview && (
          <Card title={`Backup from ${dateTime(preview.created)}`}>
            <p className="text-[12.5px] text-text-2">
              {plural(preview.records, 'record')}, {plural(preview.files, 'file')}, {bytes(preview.bytes)}. Every part is intact.
            </p>
            {preview.recent.length > 0 && <p className="mt-1 truncate text-[12px] text-text-3">Recent: {preview.recent.join(', ')}</p>}
            <div className="mt-3 space-y-2">
              <Field label="Name for the restored vault">
                <input aria-label="Name for the restored vault" className={inputCls} value={name} onChange={(e) => setName(e.target.value)} />
              </Field>
              <div className="flex items-center gap-2">
                <span className="min-w-0 flex-1 truncate font-mono text-[12px] text-text-3">{folder?.paths[0] ?? get().info?.default_folder}</span>
                <Btn size="sm" onClick={() => run(async () => setFolder((await api.pick('folder', 'Restore into')) ?? folder))}>
                  Change…
                </Btn>
              </div>
              <Btn
                variant="primary"
                disabled={!name.trim()}
                onClick={() =>
                  run(async () => {
                    const id = await runOp('Restoring', (op) => api.backupRestore(source!.token, credential, folder?.token ?? null, name, op))
                    if (!id) return
                    close()
                    await selectVault(id)
                    go('dashboard')
                    toast('Restored. Unlock it with the password from the time of the backup.', 'success')
                  })
                }
              >
                Restore
              </Btn>
            </div>
          </Card>
        )}
      </div>
    </Modal>
  )
}
