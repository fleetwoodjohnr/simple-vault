// The lock screen shows only what the vault list already says: name and location.

import { useEffect, useState } from 'react'
import { Lock } from 'lucide-react'
import { api, errorMessage } from '../lib/ipc'
import type { Picked, VaultPeek } from '../lib/types'
import { Btn, Field, inputCls } from '../ui'
import { Logo } from './Logo'
import { Card, KeyfilePicker, PasswordInput } from './shared'
import { askSecret, currentVault, refresh, run, set, toast } from './store'

export function Unlock() {
  const vault = currentVault()
  const [peek, setPeek] = useState<VaultPeek | null>(null)
  const [password, setPassword] = useState('')
  const [keyfile, setKeyfile] = useState<Picked | null>(null)
  const [recovery, setRecovery] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [securityKeys, setSecurityKeys] = useState(false)
  useEffect(() => void api.securityKeyAvailable().then(setSecurityKeys, () => {}), [])
  const [hello, setHello] = useState(false)
  useEffect(() => void api.helloAvailable().then(setHello, () => {}), [])

  useEffect(() => {
    if (vault?.available) void run(async () => setPeek(await api.vaultPeek(vault.id)))
  }, [vault?.id])

  if (!vault) return null
  if (!vault.available)
    return (
      <Centered title={vault.name}>
        <p className="text-center text-[13px] leading-relaxed text-text-2">
          The vault is not at <span className="break-all font-mono">{vault.path}</span>. Connect the drive or network folder it is on.
        </p>
        <div className="mt-3 flex justify-center gap-2">
          <Btn onClick={() => run(refresh)}>Try again</Btn>
          <Btn variant="ghost" onClick={() => run(async () => (await api.vaultForget(vault.id), await refresh()))}>
            Remove from list
          </Btn>
        </div>
      </Centered>
    )

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      const warnings = recovery ? await api.vaultUnlockRecovery(vault.id, password) : await api.vaultUnlock(vault.id, password, keyfile?.token ?? null)
      if (recovery) set({ recovered: { vault: vault.id, code: password } })
      setPassword('')
      await refresh()
      warnings.forEach((w) => toast(w, 'error'))
    } catch (err) {
      setError(errorMessage(err))
      setBusy(false)
    }
  }

  /** Unlocking by something other than a typed password or recovery key. */
  const other = async (unlock: () => Promise<string[]>) => {
    setBusy(true)
    setError('')
    try {
      const warnings = await unlock()
      await refresh()
      warnings.forEach((w) => toast(w, 'error'))
    } catch (err) {
      setError(errorMessage(err))
    } finally {
      setBusy(false)
    }
  }
  const withSecurityKey = async () => {
    const pin = await askSecret('Unlock with a security key', 'PIN of the security key')
    if (!pin) return
    toast('Touch the security key when it blinks.', 'success')
    await other(() => api.vaultUnlockSecurityKey(vault.id, pin))
  }

  const hasRecovery = peek?.slots.some((s) => s.kind === 'recovery')
  return (
    <Centered title={vault.name}>
      <form onSubmit={submit} className="space-y-3">
        {recovery ? (
          <Field label="Recovery key">
            <input aria-label="Recovery key" className={`${inputCls} font-mono`} autoFocus value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="off" spellCheck={false} />
          </Field>
        ) : (
          <Field label="Master password">
            <PasswordInput label="Master password" value={password} onChange={setPassword} autoFocus />
          </Field>
        )}
        {!recovery && peek?.keyfile && <KeyfilePicker value={keyfile} onChange={setKeyfile} />}
        {peek?.hardware && !recovery && <p className="text-[12px] text-warn">This vault also needs its security key.</p>}
        {error && (
          <p role="alert" className="text-[12.5px] text-danger">
            {error}
          </p>
        )}
        <Btn variant="primary" type="submit" className="w-full" disabled={busy || !password || (!recovery && !!peek?.keyfile && !keyfile)}>
          {busy ? 'Unlocking…' : 'Unlock'}
        </Btn>
        {peek?.slots.some((s) => s.kind === 'device' && s.here) && (
          <Btn type="button" className="w-full" disabled={busy} onClick={() => void other(() => api.vaultUnlockKeyring(vault.id))}>
            Unlock with the system keyring
          </Btn>
        )}
        {hello && peek?.slots.some((s) => s.kind === 'hello') && (
          <Btn type="button" className="w-full" disabled={busy} onClick={() => void other(() => api.vaultUnlockHello(vault.id))}>
            Unlock with Windows Hello
          </Btn>
        )}
        {securityKeys && peek?.slots.some((s) => s.kind === 'fido2') && (
          <Btn type="button" className="w-full" disabled={busy} onClick={() => void withSecurityKey()}>
            Unlock with a security key
          </Btn>
        )}
        {hasRecovery && (
          <button
            type="button"
            className="mx-auto block text-[12px] text-accent-ink hover:underline"
            onClick={() => {
              setRecovery(!recovery)
              setPassword('')
              setError('')
            }}
          >
            {recovery ? 'Use the master password' : 'Use recovery key'}
          </button>
        )}
      </form>
    </Centered>
  )
}

const Centered = ({ title, children }: { title: string; children: React.ReactNode }) => (
  <div className="flex h-full items-center justify-center overflow-y-auto p-6">
    <div className="w-full max-w-sm">
      <div className="mb-4 flex flex-col items-center gap-2">
        <div className="relative">
          <Logo className="size-14" />
          <Lock className="absolute -bottom-1 -right-1 size-5 rounded-full border border-border bg-panel p-1 text-text-2" />
        </div>
        <h1 className="max-w-full truncate text-[17px] font-semibold">{title}</h1>
      </div>
      <Card>{children}</Card>
    </div>
  </div>
)

/** First launch. */
export function Welcome() {
  return (
    <div className="flex h-screen items-center justify-center overflow-y-auto bg-bg p-6">
      <div className="w-full max-w-md text-center">
        <Logo className="mx-auto size-16" />
        <h1 className="mt-3 text-[22px] font-semibold tracking-[-0.015em]">Welcome to Simple Vault</h1>
        <p className="mt-2 text-[13px] leading-relaxed text-text-2">
          Your passwords and files, encrypted on this computer. No account, no cloud, no telemetry. If you lose your password and recovery key, nobody can get your data back.
        </p>
        <div className="mt-5 flex flex-col gap-2">
          <Btn variant="primary" onClick={() => set({ dialog: { kind: 'new-vault' } })}>
            Create a vault
          </Btn>
          <Btn
            onClick={() =>
              run(async () => {
                const p = await api.pick('open', 'Open an existing vault', 'vault')
                if (!p) return
                set({ vault: await api.vaultAdd(p.token) })
                await refresh()
              })
            }
          >
            Open an existing vault…
          </Btn>
          <Btn variant="ghost" onClick={() => set({ dialog: { kind: 'sync-download' } })}>
            Download a synced vault…
          </Btn>
          <Btn variant="ghost" onClick={() => set({ dialog: { kind: 'restore' } })}>
            Restore a backup…
          </Btn>
          <Btn variant="ghost" onClick={() => run(async () => set({ pkg: await api.pick('open', 'Open a package', 'package') }))}>
            Open an encrypted package…
          </Btn>
        </div>
      </div>
    </div>
  )
}
