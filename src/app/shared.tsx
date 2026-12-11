// Form pieces used by several screens.

import { useEffect, useState, type ReactNode } from 'react'
import { CircleHelp, Dices, Eye, EyeOff, FileKey2 } from 'lucide-react'
import { api } from '../lib/ipc'
import { kdfText } from '../lib/format'
import type { Kdf, PasswordStrength, Picked, ProfileName, Strength } from '../lib/types'
import { Btn, Field, IconBtn, Segmented, cx, inputCls } from '../ui'
import { get, run, set, useApp } from './store'
import { topicFor } from './Help'

export function PasswordInput({
  value,
  onChange,
  label,
  autoFocus,
  placeholder,
  onGenerate,
  autoComplete = 'off',
}: {
  value: string
  onChange: (v: string) => void
  label: string
  autoFocus?: boolean
  placeholder?: string
  onGenerate?: boolean
  autoComplete?: string
}) {
  const [shown, setShown] = useState(false)
  return (
    <div className="relative flex items-center">
      <input
        aria-label={label}
        className={cx(inputCls, 'pr-16 font-mono')}
        type={shown ? 'text' : 'password'}
        value={value}
        autoFocus={autoFocus}
        placeholder={placeholder}
        autoComplete={autoComplete}
        spellCheck={false}
        onChange={(e) => onChange(e.target.value)}
      />
      <div className="absolute right-1 flex">
        {onGenerate && (
          <IconBtn
            label="Generate a strong password"
            size="sm"
            onClick={() =>
              run(async () => {
                const [g] = await api.passwordGenerate({ mode: 'password', length: 20, lower: true, upper: true, digits: true, symbols: true, custom: '', exclude: '', avoid_ambiguous: true })
                onChange(g.value)
                setShown(true)
              })
            }
          >
            <Dices className="size-4" />
          </IconBtn>
        )}
        <IconBtn label={shown ? 'Hide' : 'Show'} size="sm" onClick={() => setShown(!shown)}>
          {shown ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
        </IconBtn>
      </div>
    </div>
  )
}

const LEVELS = ['Very weak', 'Weak', 'Fair', 'Good', 'Strong']

export function StrengthMeter({ password }: { password: string }) {
  const [s, setS] = useState<PasswordStrength | null>(null)
  useEffect(() => {
    if (!password) return setS(null)
    const t = setTimeout(() => run(async () => setS(await api.passwordStrength(password))), 200)
    return () => clearTimeout(t)
  }, [password])
  if (!s) return null
  return (
    <div className="mt-1.5" aria-live="polite">
      <div className="flex gap-1" aria-hidden="true">
        {[0, 1, 2, 3].map((i) => (
          <span key={i} className={cx('h-1 flex-1 rounded-full', i < s.score ? (s.score >= 3 ? 'bg-success' : 'bg-warn') : 'bg-border')} />
        ))}
      </div>
      <p className="mt-1 text-[11.5px] text-text-3">
        {LEVELS[s.score]} — an attacker with your encrypted file would need about {s.crack_time}. {s.warning} {s.suggestions.join(' ')}
      </p>
    </div>
  )
}

/** A new password typed twice. `onValid` gets '' until both match. */
export function NewPassword({ label, onValid }: { label: string; onValid: (v: string) => void }) {
  const [a, setA] = useState('')
  const [b, setB] = useState('')
  useEffect(() => onValid(a && a === b ? a : ''), [a, b])
  return (
    <>
      <Field label={label}>
        <PasswordInput label={label} value={a} onChange={setA} onGenerate autoComplete="new-password" />
        <StrengthMeter password={a} />
      </Field>
      <Field label={`Confirm ${label.toLowerCase()}`} hint={b && a !== b ? <span className="text-danger">The passwords do not match.</span> : undefined}>
        <PasswordInput label={`Confirm ${label.toLowerCase()}`} value={b} onChange={setB} autoComplete="new-password" />
      </Field>
    </>
  )
}

export function KeyfilePicker({ value, onChange, allowNew }: { value: Picked | null; onChange: (p: Picked | null) => void; allowNew?: boolean }) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <Btn size="sm" type="button" onClick={() => run(async () => onChange((await api.pick('open', 'Choose a keyfile', 'keyfile')) ?? value))}>
        <FileKey2 className="size-3.5" /> Choose keyfile…
      </Btn>
      {allowNew && (
        <Btn
          size="sm"
          type="button"
          variant="ghost"
          onClick={() =>
            run(async () => {
              const p = await api.pick('save', 'Save the new keyfile', 'keyfile', 'my-vault.svkey')
              if (!p) return
              await api.keyfileNew(p.token)
              onChange(p)
            })
          }
        >
          Create a new one…
        </Btn>
      )}
      {value && (
        <>
          <span className="truncate text-[12px] text-text-2" title={value.paths[0]}>
            {value.names[0]}
          </span>
          <Btn size="sm" variant="ghost" type="button" onClick={() => onChange(null)}>
            Remove
          </Btn>
        </>
      )}
    </div>
  )
}

const ABOUT: Record<ProfileName | 'custom', string> = {
  performance: 'For slow or low-memory devices. Fastest to unlock.',
  balanced: 'Everyday use.',
  strong: 'Recommended for passwords and sensitive documents.',
  maximum: 'Most expensive to guess. Needs 1 GiB of free memory to unlock. Add a keyfile for a second factor.',
  custom: 'Choose the cipher and key derivation yourself.',
}

/** Times the profiles here and says which suits this computer. It never changes the choice. */
async function recommend(profiles: { name: ProfileName; kdf: Kdf }[]): Promise<string> {
  const time = async (name: ProfileName) => (await api.benchmark(profiles.find((p) => p.name === name)!.kdf)) / 1000
  const strong = await time('strong')
  if (strong <= 3) return `Strong is a good choice here: unlocking takes ${strong.toFixed(1)} s.`
  const balanced = await time('balanced')
  return `Strong takes ${strong.toFixed(1)} s here; Balanced (${balanced.toFixed(1)} s) is a reasonable choice if that is too slow.`
}

/** Security profile, with what it means and a real timing on this computer. */
export function StrengthPicker({ value, onChange }: { value: Strength; onChange: (s: Strength) => void }) {
  const info = useApp((s) => s.info)!
  const name = 'profile' in value ? value.profile : 'custom'
  const profile = info.profiles.find((p) => p.name === name)
  const kdf: Kdf = 'profile' in value ? profile!.kdf : value.kdf
  const cipher = 'profile' in value ? profile!.cipher : value.cipher
  const [timing, setTiming] = useState<string>('')
  useEffect(() => setTiming(''), [JSON.stringify(kdf)])
  const custom = (patch: Partial<{ cipher: number; kdf: Kdf }>) => onChange({ cipher, kdf, ...patch })
  const num = (label: string, v: number, apply: (n: number) => void) => (
    <label className="block text-[12px] text-text-2">
      {label}
      <input aria-label={label} type="number" className={cx(inputCls, 'mt-1')} value={v} onChange={(e) => apply(Math.trunc(Number(e.target.value)) || 0)} />
    </label>
  )
  return (
    <div>
      <Segmented<ProfileName | 'custom'>
        label="Security profile"
        value={name}
        options={[
          { value: 'performance', label: 'Performance' },
          { value: 'balanced', label: 'Balanced' },
          { value: 'strong', label: 'Strong' },
          { value: 'maximum', label: 'Maximum' },
          { value: 'custom', label: 'Custom' },
        ]}
        onChange={(v) => onChange(v === 'custom' ? { cipher, kdf } : { profile: v })}
      />
      <p className="mt-2 text-[12px] leading-relaxed text-text-2">{ABOUT[name]}</p>
      <p className="mt-1 text-[11.5px] text-text-3">
        {info.ciphers.find((c) => c[0] === cipher)?.[1]} ({cipher === 2 ? 128 : 256}-bit key) · {kdfText(kdf)}
      </p>
      {name === 'custom' && (
        <div className="mt-2 grid grid-cols-3 gap-2">
          <label className="block text-[12px] text-text-2">
            Cipher
            <select aria-label="Cipher" className={cx(inputCls, 'mt-1')} value={cipher} onChange={(e) => custom({ cipher: Number(e.target.value) })}>
              {info.ciphers.map(([id, n]) => (
                <option key={id} value={id}>
                  {n}
                </option>
              ))}
            </select>
          </label>
          <label className="block text-[12px] text-text-2">
            Key derivation
            <select
              aria-label="Key derivation"
              className={cx(inputCls, 'mt-1')}
              value={kdf.name}
              onChange={(e) =>
                custom({
                  kdf:
                    e.target.value === 'argon2id'
                      ? { name: 'argon2id', m_kib: 262144, t: 4, p: 4 }
                      : e.target.value === 'scrypt'
                        ? { name: 'scrypt', log_n: 17, r: 8, p: 1 }
                        : { name: 'pbkdf2-sha256', iterations: 600000 },
                })
              }
            >
              <option value="argon2id">Argon2id</option>
              <option value="scrypt">scrypt (compatibility)</option>
              <option value="pbkdf2-sha256">PBKDF2 (compatibility)</option>
            </select>
          </label>
          <span />
          {kdf.name === 'argon2id' && (
            <>
              {num('Memory (MiB)', Math.round(kdf.m_kib / 1024), (n) => custom({ kdf: { ...kdf, m_kib: n * 1024 } }))}
              {num('Passes', kdf.t, (t) => custom({ kdf: { ...kdf, t } }))}
              {num('Lanes', kdf.p, (p) => custom({ kdf: { ...kdf, p } }))}
            </>
          )}
          {kdf.name === 'scrypt' && (
            <>
              {num('log2 N', kdf.log_n, (log_n) => custom({ kdf: { ...kdf, log_n } }))}
              {num('r', kdf.r, (r) => custom({ kdf: { ...kdf, r } }))}
              {num('p', kdf.p, (p) => custom({ kdf: { ...kdf, p } }))}
            </>
          )}
          {kdf.name === 'pbkdf2-sha256' && num('Iterations', kdf.iterations, (iterations) => custom({ kdf: { ...kdf, iterations } }))}
        </div>
      )}
      <div className="mt-1.5 flex items-center gap-2">
        <Btn
          size="sm"
          variant="ghost"
          type="button"
          onClick={() => {
            setTiming('Measuring…')
            void run(async () => setTiming(`Unlocking takes ${((await api.benchmark(kdf)) / 1000).toFixed(1)} s on this computer.`)).then(() =>
              setTiming((t) => (t === 'Measuring…' ? '' : t))
            )
          }}
        >
          Time it on this computer
        </Btn>
        <Btn
          size="sm"
          variant="ghost"
          type="button"
          onClick={() => {
            setTiming('Measuring…')
            void run(async () => setTiming(await recommend(info.profiles))).then(() => setTiming((t) => (t === 'Measuring…' ? '' : t)))
          }}
        >
          Recommend one
        </Btn>
        <span className="text-[11.5px] text-text-3">{timing}</span>
      </div>
    </div>
  )
}

export function Page({ title, subtitle, actions, children, flush }: { title: ReactNode; subtitle?: ReactNode; actions?: ReactNode; children: ReactNode; flush?: boolean }) {
  return (
    <div className="flex h-full flex-col">
      <div className="flex flex-wrap items-center gap-2 px-6 pb-3 pt-5">
        <div className="min-w-0 flex-1">
          <h1 className="truncate text-[19px] font-semibold tracking-[-0.015em]">{title}</h1>
          {subtitle && <p className="mt-0.5 text-[12.5px] text-text-2">{subtitle}</p>}
        </div>
        {actions}
        <IconBtn label="Help with this page" onClick={() => set({ dialog: { kind: 'help', topic: topicFor(get().page) } })}>
          <CircleHelp className="size-4" />
        </IconBtn>
      </div>
      <div className={cx('min-h-0 flex-1', !flush && 'overflow-y-auto px-6 pb-6')}>{children}</div>
    </div>
  )
}

export const Card = ({ title, children, actions, className }: { title?: ReactNode; children: ReactNode; actions?: ReactNode; className?: string }) => (
  <section className={cx('rounded-xl border border-border bg-panel p-4 shadow-[0_1px_2px_rgb(0_0_0/0.04)]', className)}>
    {title && (
      <div className="mb-2.5 flex items-center justify-between gap-2">
        <h2 className="text-[13px] font-semibold">{title}</h2>
        {actions}
      </div>
    )}
    {children}
  </section>
)

export const Empty = ({ icon, title, children }: { icon: ReactNode; title: string; children?: ReactNode }) => (
  <div className="flex h-full min-h-60 flex-col items-center justify-center gap-2 text-center">
    <div className="text-text-3 [&>svg]:size-9">{icon}</div>
    <p className="text-[14px] font-medium">{title}</p>
    {children && <div className="max-w-sm text-[12.5px] leading-relaxed text-text-2">{children}</div>}
  </div>
)

export const Row = ({ title, hint, children }: { title: ReactNode; hint?: ReactNode; children?: ReactNode }) => (
  <div className="flex items-center justify-between gap-4 border-b border-border py-2.5 last:border-0">
    <div className="min-w-0">
      <p className="text-[13px] font-medium">{title}</p>
      {hint && <p className="mt-0.5 text-[12px] leading-relaxed text-text-3">{hint}</p>}
    </div>
    <div className="flex shrink-0 items-center gap-2">{children}</div>
  </div>
)
