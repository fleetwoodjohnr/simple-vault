// Security Center: what protects the current vault, and what to do next. Facts, not scores.

import { useEffect, useState } from 'react'
import { AlertTriangle, CheckCircle2, ShieldCheck, Trash2 } from 'lucide-react'
import { api } from '../lib/ipc'
import { date, dateTime, kdfText } from '../lib/format'
import type { Auth, Event, Picked, Report, Settings, SlotInfo, Strength } from '../lib/types'
import { Btn, Field, IconBtn, Modal, Switch, inputCls, cx } from '../ui'
import { Card, KeyfilePicker, NewPassword, Page, Row, StrengthPicker } from '../app/shared'
import { askAuth, askSecret, askText, confirm, currentVault, go, mutate, run, runOp, set, toast, useApp, withAuth } from '../app/store'
import { BackupDialog } from './Vaults'
import { Health } from './Health'
import { Sync } from './Sync'

export interface Advice {
  text: string
  action?: { label: string; run: () => unknown }
}

/** Concrete, checkable recommendations. Shared with the dashboard. */
export function useAdvice(): Advice[] {
  const overview = useApp((s) => s.overview)
  const vault = useApp(currentVault)
  const items = useApp((s) => s.items)
  if (!overview || !vault) return []
  const out: Advice[] = []
  const security = { label: 'Open Security Center', run: () => go('security') }
  if (!overview.slots.some((s) => s.kind === 'recovery')) out.push({ text: 'There is no recovery key. A forgotten password would lose the vault.', action: security })
  if (!vault.backup.last) out.push({ text: 'This vault has never been backed up.', action: security })
  else if (Date.now() - vault.backup.last > 30 * 86_400_000) out.push({ text: `The last backup is from ${date(vault.backup.last)}.`, action: security })
  if (overview.settings.auto_lock_minutes === 0) out.push({ text: 'Auto-lock is off.', action: security })
  if (!overview.settings.lock_on_screen_lock) out.push({ text: 'The vault stays open when the screen locks.', action: security })
  if (overview.kdf && overview.kdf.name !== 'argon2id') out.push({ text: 'A compatibility key derivation is in use. Argon2id resists guessing better.', action: security })
  if (overview.kdf?.name === 'argon2id' && overview.kdf.m_kib < 65536) out.push({ text: 'The key derivation uses little memory, which makes guessing cheaper.', action: security })
  const expired = items.filter((i) => !i.trashed && i.expires && i.expires < Date.now()).length
  if (expired) out.push({ text: `${expired} record(s) have expired.`, action: { label: 'View', run: () => go('all') } })
  return out
}

const SLOT_NAMES: Record<SlotInfo['kind'], string> = { password: 'Master password', recovery: 'Recovery key', device: 'System keyring', hello: 'Windows Hello', fido2: 'Security key' }

export function Security() {
  const overview = useApp((s) => s.overview)
  const vault = useApp(currentVault)
  const info = useApp((s) => s.info)!
  const advice = useAdvice()
  const [changing, setChanging] = useState(false)
  const [rotating, setRotating] = useState(false)
  const [backup, setBackup] = useState(false)
  const [report, setReport] = useState<Report | null>(null)
  const [log, setLog] = useState<Event[] | null>(null)
  const [securityKeys, setSecurityKeys] = useState(false)
  useEffect(() => void api.securityKeyAvailable().then(setSecurityKeys, () => {}), [])
  const [hello, setHello] = useState(false)
  useEffect(() => void api.helloAvailable().then(setHello, () => {}), [])
  /** Whether a keyring service answers; unknown until asked. */
  const [keyring, setKeyring] = useState<boolean | null>(null)
  useEffect(() => {
    api.keyringAvailable().then(setKeyring, () => setKeyring(false))
  }, [])
  useEffect(() => {
    setReport(null)
    setLog(null)
  }, [vault?.id])
  if (!overview || !vault) return null
  const s = overview.settings

  const save = (patch: Partial<Settings>) =>
    mutate(() => withAuth('Confirm the change', (auth) => api.vaultSetSettings(vault.id, { ...s, ...patch }, auth)))
  const number = (key: keyof Settings, label: string, hint: string) => (
    <Row title={label} hint={hint}>
      <input
        key={`${vault.id}:${s[key]}`}
        aria-label={label}
        type="number"
        min={0}
        className={cx(inputCls, '!w-24')}
        defaultValue={s[key] as number}
        onBlur={(e) => {
          const n = Math.max(0, Math.trunc(Number(e.target.value)) || 0)
          if (n !== s[key]) void save({ [key]: n })
        }}
      />
    </Row>
  )
  const toggle = (key: keyof Settings, label: string, hint?: string) => (
    <Row title={label} hint={hint}>
      <Switch label={label} checked={!!s[key]} onChange={(v) => save({ [key]: v })} />
    </Row>
  )

  const newRecovery = async () => {
    const auth = await askAuth('Make a new recovery key')
    if (!auth) return
    const code = await run(() => api.vaultNewRecovery(vault.id, auth))
    if (code) set({ dialog: { kind: 'recovery', code, vault: vault.id } })
    await mutate(async () => {})
  }
  const testRecovery = async () => {
    const code = await askText('Test the recovery key', 'Type the key from your sheet')
    if (!code) return
    const ok = await run(() => api.vaultVerifyRecovery(vault.id, code))
    if (ok !== undefined) toast(ok ? 'That recovery key opens this vault' : 'That key does not open this vault', ok ? 'success' : 'error')
  }
  const removeSlot = async (slot: SlotInfo) => {
    if (!(await confirm(`Remove ${SLOT_NAMES[slot.kind]}?`, 'It will no longer open this vault.', 'Remove', true))) return
    const auth = await askAuth('Confirm removal')
    if (auth) await mutate(() => api.vaultRemoveSlot(vault.id, auth, slot.id))
  }
  const addSecurityKey = async () => {
    const auth = await askAuth('Add a security key')
    if (!auth) return
    const pin = await askSecret('Add a security key', 'PIN of the security key')
    if (!pin) return
    toast('Touch the security key each time it blinks: three times.', 'success')
    await mutate(async () => (await api.vaultEnableSecurityKey(vault.id, auth, pin), toast('Security key added.', 'success')))
  }

  const addHello = async () => {
    const auth = await askAuth('Turn on Windows Hello unlock')
    if (auth) await mutate(async () => (await api.vaultEnableHello(vault.id, auth), toast('Windows Hello added.', 'success')))
  }

  const enableKeyring = async () => {
    const auth = await askAuth('Turn on system keyring unlock')
    if (auth) await mutate(() => api.vaultEnableKeyring(vault.id, auth))
  }
  const check = async () => {
    const r = await runOp('Checking every file', (op) => api.vaultCheck(vault.id, op))
    if (r) setReport(r)
  }

  const recovery = overview.slots.find((x) => x.kind === 'recovery')
  const problems = report ? report.missing.length + report.corrupt.length + report.damaged_snapshots.length : 0

  return (
    <Page title="Security Center" subtitle={`${vault.name} · version ${info.version}`}>
      <div className="mx-auto max-w-2xl space-y-3">
        <Card title="Recommendations">
          {advice.length === 0 ? (
            <p className="flex items-center gap-2 text-[13px]">
              <CheckCircle2 className="size-4 text-success" /> Nothing to suggest for this vault's setup.
            </p>
          ) : (
            <ul className="space-y-1.5">
              {advice.map((a) => (
                <li key={a.text} className="flex items-start gap-2 text-[13px]">
                  <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-warn" /> {a.text}
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Health vault={vault.id} />

        <Card title="Encryption">
          <Row title={overview.cipher} hint={overview.kdf ? kdfText(overview.kdf) : undefined}>
            <Btn size="sm" onClick={() => setRotating(true)}>
              Change algorithm or rotate keys…
            </Btn>
          </Row>
          <Row title="Master password" hint={overview.keyfile ? 'A keyfile is also required.' : 'No keyfile.'}>
            <Btn size="sm" onClick={() => setChanging(true)}>
              Change password…
            </Btn>
          </Row>
          {overview.slots
            .filter((x) => x.kind !== 'password' && x.kind !== 'recovery')
            .map((slot) => (
              <Row key={slot.id} title={slot.here ? SLOT_NAMES[slot.kind] : `${SLOT_NAMES[slot.kind]} (another computer)`} hint={`Added ${date(slot.created)}`}>
                <IconBtn label={`Remove ${SLOT_NAMES[slot.kind]}${slot.here ? '' : ' (another computer)'}`} size="sm" onClick={() => run(() => removeSlot(slot))}>
                  <Trash2 className="size-3.5" />
                </IconBtn>
              </Row>
            ))}
          {hello && (
            <Row
              title="Windows Hello unlock"
              hint="Experimental: never yet run on a computer with Windows Hello. Adds a way to open this vault on this computer with your face, fingerprint or Windows PIN. The master password keeps working."
            >
              <Btn size="sm" onClick={() => run(addHello)}>
                Add…
              </Btn>
            </Row>
          )}
          {securityKeys && (
            <Row
              title="Security key unlock"
              hint="Experimental: never yet used with a real security key. Adds a way to open this vault with a FIDO2 key and its PIN. The master password keeps working."
            >
              <Btn size="sm" onClick={() => run(addSecurityKey)}>
                Add…
              </Btn>
            </Row>
          )}
          {!overview.slots.some((x) => x.kind === 'device' && x.here) && (
            <Row
              title="System keyring unlock"
              hint={
                keyring === false
                  ? 'Not available: no keyring service is running on this computer.'
                  : 'Off. Opens this vault without the password for anyone signed in to your account here, and any program running as you. It is not biometric.'
              }
            >
              <Btn size="sm" disabled={!keyring} onClick={() => run(enableKeyring)}>
                Turn on…
              </Btn>
            </Row>
          )}
          <Row title="Recovery key" hint={recovery ? `Made ${date(recovery.created)}. Making a new one cancels it.` : 'None. A forgotten password would lose the vault.'}>
            {recovery && (
              <>
                <Btn size="sm" variant="ghost" onClick={() => run(testRecovery)}>
                  Test…
                </Btn>
                <IconBtn label="Remove recovery key" size="sm" onClick={() => run(() => removeSlot(recovery))}>
                  <Trash2 className="size-3.5" />
                </IconBtn>
              </>
            )}
            <Btn size="sm" onClick={() => run(newRecovery)}>
              New recovery key…
            </Btn>
          </Row>
        </Card>

        <Sync vault={vault.id} />

        <Card title="Locking">
          {number('auto_lock_minutes', 'Lock after idle minutes', '0 turns idle locking off.')}
          {toggle('lock_on_sleep', 'Lock when the computer sleeps')}
          {toggle('lock_on_screen_lock', 'Lock when the screen locks or users switch')}
          {toggle('lock_on_minimize', 'Lock when the window is minimized')}
          {toggle('lock_on_close', 'Lock when the window closes', 'Off: Simple Vault keeps running in the tray, and the browser extension can still fill.')}
          {toggle('reauth_reveal', 'Ask for the password before showing, copying or exporting secrets and files')}
        </Card>

        <Card title="Data">
          <Row title="Backups" hint={vault.backup.last ? `Last: ${dateTime(vault.backup.last)}` : 'Never backed up'}>
            <Btn size="sm" onClick={() => setBackup(true)}>
              Back up…
            </Btn>
          </Row>
          <Row title="Integrity" hint="Decrypts and checks every stored file. Nothing is changed or deleted.">
            <Btn size="sm" onClick={() => run(check)}>
              <ShieldCheck className="size-3.5" /> Check now
            </Btn>
          </Row>
          {report && (
            <div className="py-2 text-[12.5px]" role="status">
              {problems === 0 ? (
                <p className="text-success">All {report.objects} stored files are intact.</p>
              ) : (
                <div className="text-danger">
                  <p>{problems} problem(s). Restore the affected items from a backup; nothing has been removed.</p>
                  <ul className="mt-1 list-disc pl-5">
                    {report.missing.map((x) => (
                      <li key={x}>Missing: {x}</li>
                    ))}
                    {report.corrupt.map((x) => (
                      <li key={x}>Damaged: {x}</li>
                    ))}
                    {report.damaged_snapshots.map((x) => (
                      <li key={x}>Damaged catalog copy: {x}</li>
                    ))}
                  </ul>
                </div>
              )}
              {report.interrupted.length > 0 && <p className="text-text-3">{report.interrupted.length} leftover(s) from interrupted writes.</p>}
            </div>
          )}
          {number('versions_kept', 'Old file versions to keep', 'Per file.')}
          {number('trash_days', 'Empty Trash after days', '0 keeps trashed items until you delete them.')}
          {number('rotate_days', 'Remind to change passwords after days', '0 = no default reminder.')}
          {number('quota_mb', 'Storage limit (MB)', '0 = no limit.')}
          {toggle('index_contents', 'Search inside text files', 'Keeps an encrypted copy of their text in the catalog, which makes it larger.')}
        </Card>

        <Card
          title="Activity log"
          actions={
            <Btn size="sm" variant="ghost" onClick={() => run(async () => setLog(log ? null : await api.vaultLog(vault.id)))}>
              {log ? 'Hide' : 'Show'}
            </Btn>
          }
        >
          {toggle('activity_log', 'Record unlocks, exports, backups and security changes', 'Stored encrypted in the vault, without any secrets. Someone with the password could edit it, so it is not proof against them.')}
          {log && (
            <ul className="mt-2 max-h-64 overflow-y-auto text-[12px]">
              {log.map((e, i) => (
                <li key={i} className="flex gap-3 border-b border-border py-1">
                  <span className="w-40 shrink-0 text-text-3">{dateTime(e.at)}</span>
                  <span>
                    {e.kind.replace(/-/g, ' ')}
                    {e.detail && `: ${e.detail}`}
                  </span>
                </li>
              ))}
              {!log.length && <li className="text-text-3">Nothing recorded yet.</li>}
            </ul>
          )}
        </Card>

        <Card title="What this cannot protect against">
          <p className="text-[12px] leading-relaxed text-text-2">
            Malware or an administrator on this computer can read data while a vault is unlocked. A weak password can be guessed from a copy of the vault: the unlock delay in this app does not apply to
            someone attacking the files directly. Simple Vault has not had an independent security audit.
          </p>
        </Card>
      </div>
      {changing && <ChangePassword onClose={() => setChanging(false)} />}
      {rotating && <Rotate onClose={() => setRotating(false)} />}
      {backup && <BackupDialog vault={vault} onClose={() => setBackup(false)} />}
    </Page>
  )
}

function CurrentPassword({ onChange }: { onChange: (a: Auth | null) => void }) {
  const keyfileNeeded = useApp((s) => !!s.overview?.keyfile)
  const [password, setPassword] = useState('')
  const [keyfile, setKeyfile] = useState<Picked | null>(null)
  useEffect(() => onChange(password && (!keyfileNeeded || keyfile) ? { password, keyfile: keyfile?.token ?? null } : null), [password, keyfile])
  return (
    <>
      <Field label="Current master password">
        <input aria-label="Current master password" type="password" className={inputCls} value={password} onChange={(e) => setPassword(e.target.value)} />
      </Field>
      {keyfileNeeded && <KeyfilePicker value={keyfile} onChange={setKeyfile} />}
    </>
  )
}

function ChangePassword({ onClose }: { onClose: () => void }) {
  const vault = useApp((s) => s.vault)!
  const [auth, setAuth] = useState<Auth | null>(null)
  const [password, setPassword] = useState('')
  const [useKeyfile, setUseKeyfile] = useState(!!useApp.getState().overview?.keyfile)
  const [keyfile, setKeyfile] = useState<Picked | null>(null)
  const submit = () =>
    run(async () => {
      await api.vaultChangePassword(vault, auth, password, useKeyfile ? (keyfile?.token ?? null) : null, null)
      toast('Master password changed. Older backups still open with the old one.', 'success')
      onClose()
      await mutate(async () => {})
    })
  return (
    <Modal
      open
      onOpenChange={onClose}
      title="Change master password"
      description="Data is not re-encrypted: only the key that unlocks it is wrapped again. If the old password may be known to someone, rotate the keys as well."
      footer={
        <Btn variant="primary" disabled={!auth || !password || (useKeyfile && !keyfile)} onClick={submit}>
          Change password
        </Btn>
      }
    >
      <div className="space-y-3">
        <CurrentPassword onChange={setAuth} />
        <NewPassword label="New master password" onValid={setPassword} />
        <label className="flex items-center gap-2 text-[12.5px]">
          <Switch label="Require a keyfile" checked={useKeyfile} onChange={setUseKeyfile} /> Require a keyfile
        </label>
        {useKeyfile && <KeyfilePicker value={keyfile} onChange={setKeyfile} allowNew />}
      </div>
    </Modal>
  )
}

function Rotate({ onClose }: { onClose: () => void }) {
  const vault = useApp((s) => s.vault)!
  const [auth, setAuth] = useState<Auth | null>(null)
  const [strength, setStrength] = useState<Strength>({ profile: 'strong' })
  const submit = () =>
    run(async () => {
      const dest = await api.pick('folder', 'Folder for the backup made first')
      if (!dest) return
      onClose()
      const code = await runOp('Backing up and re-encrypting', async (op) => (await api.vaultRotate(vault, auth!, strength, dest.token, op)) ?? '')
      if (code === undefined) return
      toast('Keys rotated and data re-encrypted', 'success')
      if (code) set({ dialog: { kind: 'recovery', code, vault } })
    })
  return (
    <Modal
      open
      onOpenChange={onClose}
      title="Rotate keys and change algorithm"
      description="Makes new keys and re-encrypts everything. A full backup is made first. Other unlock methods are removed and a new recovery key is issued."
      width={560}
      footer={
        <Btn variant="primary" disabled={!auth} onClick={submit}>
          Choose backup folder and rotate
        </Btn>
      }
    >
      <div className="space-y-3">
        <CurrentPassword onChange={setAuth} />
        <StrengthPicker value={strength} onChange={setStrength} />
      </div>
    </Modal>
  )
}
