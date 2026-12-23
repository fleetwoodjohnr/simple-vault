// Application preferences. Per-vault security settings are in the Security Center.

import { useEffect, useState } from 'react'
import { api } from '../lib/ipc'
import { date } from '../lib/format'
import type { BrowserSetup, BrowserStatus, Prefs } from '../lib/types'
import { Btn, Kbd, Segmented, Slider, Switch, cx, inputCls } from '../ui'
import { allCommands, eventToShortcut, formatShortcut, shortcutFor, accelerator, isMac } from '../app/commands'
import { PAGES } from '../app/pages'
import { Card, Page, Row } from '../app/shared'
import { askAuth, checkForUpdates, copied, installUpdate, mutate, run, setUi, toast, useApp } from '../app/store'
import { ACCENTS } from '../app/accents'
import { applyAccent, applyTheme, type ThemePref } from '../app/theme'

export function SettingsPage() {
  const info = useApp((s) => s.info)!
  const update = useApp((s) => s.update)
  const accent = useApp((s) => s.accent)
  const theme = useApp((s) => s.theme)
  const [recording, setRecording] = useState<string | null>(null)
  const [integrated, setIntegrated] = useState<boolean | null>(null)
  useEffect(() => {
    void run(async () => setIntegrated(await api.integrationGet()))
  }, [])
  const prefs = info.prefs
  const save = (patch: Partial<Prefs>) => mutate(() => api.setPrefs({ ...prefs, ...patch }))
  const toggle = (key: keyof Prefs, title: string, hint?: string) => (
    <Row title={title} hint={hint}>
      <Switch label={title} checked={!!prefs[key]} onChange={(v) => save({ [key]: v })} />
    </Row>
  )
  const nav = { collapsed: false, hidden: [] as string[], ...info.ui?.nav }
  const shortcuts = info.ui?.shortcuts ?? {}

  return (
    <Page title="Settings" subtitle={`Simple Vault ${info.version}${info.portable ? ' · portable' : ''}`}>
      <div className="mx-auto max-w-2xl space-y-3">
        <Card title="Appearance">
          <Row title="Theme">
            <Segmented<ThemePref>
              label="Theme"
              value={theme}
              options={[
                { value: 'light', label: 'Light' },
                { value: 'dark', label: 'Dark' },
                { value: 'system', label: 'System' },
              ]}
              onChange={applyTheme}
            />
          </Row>
          <Row title="Colour">
            <div role="radiogroup" aria-label="Colour" className="flex flex-wrap justify-end gap-1.5">
              {ACCENTS.map((a) => (
                <button
                  key={a.id}
                  role="radio"
                  aria-checked={accent === a.id}
                  aria-label={a.label}
                  title={a.label}
                  onClick={() => applyAccent(a.id)}
                  className={cx('size-6 rounded-full border-2', accent === a.id ? 'border-text' : 'border-transparent')}
                  style={{ background: a.color }}
                />
              ))}
            </div>
          </Row>
          <div className="py-2.5">
            <Slider label="Size %" value={Math.round((info.ui?.scale ?? 1) * 100)} min={80} max={150} onChange={(n) => setUi({ scale: n / 100 })} />
          </div>
          <details className="py-2">
            <summary className="cursor-pointer text-[13px] font-medium">Sidebar entries</summary>
            <div className="mt-2 grid grid-cols-2 gap-1">
              {PAGES.filter((p) => !['dashboard', 'settings'].includes(p.id)).map((p) => (
                <label key={p.id} className="flex items-center gap-2 text-[12.5px]">
                  <input
                    type="checkbox"
                    checked={!nav.hidden.includes(p.id)}
                    onChange={(e) => setUi({ nav: { ...nav, hidden: e.target.checked ? nav.hidden.filter((h) => h !== p.id) : [...nav.hidden, p.id] } })}
                  />
                  {p.label}
                </label>
              ))}
            </div>
          </details>
        </Card>

        <Card title="Privacy">
          <Row title="Clear the clipboard after (seconds)" hint="0 leaves copied secrets on the clipboard. Clipboard managers may keep their own history.">
            <input
              key={prefs.clipboard_seconds}
              aria-label="Clipboard clear seconds"
              type="number"
              min={0}
              max={3600}
              className={cx(inputCls, '!w-24')}
              defaultValue={prefs.clipboard_seconds}
              onBlur={(e) => {
                const n = Math.min(3600, Math.max(0, Math.trunc(Number(e.target.value)) || 0))
                if (n !== prefs.clipboard_seconds) void save({ clipboard_seconds: n })
              }}
            />
          </Row>
          {toggle(
            'content_protection',
            'Keep the window out of screenshots',
            info.platform === 'linux' ? 'Linux offers applications no way to do this, so it has no effect here.' : 'Uses the system’s window protection. It cannot stop a camera or all capture tools.'
          )}
          <Row title="Fill new passwords" hint="A new login starts with a generated password, so adding one takes a title, a username and Ctrl+Enter.">
            <Switch label="Fill new passwords" checked={info.ui?.autofill !== false} onChange={(autofill) => setUi({ autofill })} />
          </Row>
          <Row title="Privacy mode" hint="Blur the window whenever it is not in front.">
            <Switch label="Privacy mode" checked={!!info.ui?.privacy} onChange={(privacy) => setUi({ privacy })} />
          </Row>
        </Card>

        <Card title="Updates">
          {toggle('update_check', 'Check for updates automatically', 'Asks GitHub for the latest release. Nothing about you or your vaults is sent.')}
          <Row title="Check every (hours)">
            <input
              key={prefs.update_interval_hours}
              aria-label="Update check interval in hours"
              type="number"
              min={1}
              className={cx(inputCls, '!w-24')}
              defaultValue={prefs.update_interval_hours}
              onBlur={(e) => {
                const n = Math.max(1, Math.trunc(Number(e.target.value)) || 24)
                if (n !== prefs.update_interval_hours) void save({ update_interval_hours: n })
              }}
            />
          </Row>
          <Row title="Channel" hint="Beta also receives pre-releases.">
            <Segmented<Prefs['update_channel']>
              label="Update channel"
              value={prefs.update_channel}
              options={[
                { value: 'stable', label: 'Stable' },
                { value: 'beta', label: 'Beta' },
              ]}
              onChange={(update_channel) => save({ update_channel })}
            />
          </Row>
          <Row
            title={update?.version ? `Version ${update.version} is available` : `This is version ${info.version}`}
            hint={update?.blocked ?? (update?.stale ? 'The release information has expired.' : undefined)}
          >
            <Btn onClick={() => checkForUpdates(false)}>Check now</Btn>
            {update?.version && !update.blocked && (
              <Btn variant="primary" onClick={() => run(installUpdate)}>
                Install…
              </Btn>
            )}
          </Row>
          {update?.notes && <p className="select-text whitespace-pre-wrap py-2 text-[12px] text-text-2">{update.notes}</p>}
        </Card>

        <Card title="Window and desktop">
          {info.tray ? (
            <>
              {toggle('close_to_tray', 'Keep running in the system tray when closed', "Vaults stay unlocked unless a vault's Security settings lock it on close.")}
              {info.autostart && (
                <Row title="Start in the background when you log in" hint="Keeps the browser extension working. Open Simple Vault as usual to show the window.">
                  <Switch
                    label="Start in the background when you log in"
                    checked={prefs.start_at_login}
                    onChange={(v) => save({ start_at_login: v, close_to_tray: v || prefs.close_to_tray })}
                  />
                </Row>
              )}
            </>
          ) : (
            <Row title="System tray" hint="Not available: this system has no tray library (libayatana-appindicator or libappindicator)." />
          )}
          {toggle('notifications', 'System notifications', 'For locking after inactivity and failed automatic backups. They never show vault contents.')}
          {integrated !== null && (
            <Row title="File manager menu" hint="Adds “Encrypt with Simple Vault” to files and folders.">
              <Switch
                label="File manager menu"
                checked={integrated}
                onChange={(v) =>
                  run(async () => {
                    await api.integrationSet(v)
                    setIntegrated(v)
                  })
                }
              />
            </Row>
          )}
          <Row title="Quick access from anywhere" hint="A system-wide shortcut that opens search. Wayland desktops do not pass these to apps: there, bind a desktop shortcut that runs simple-vault.">
            {recording === 'global' ? (
              <input
                autoFocus
                aria-label="Quick access shortcut"
                className={cx(inputCls, '!w-40')}
                placeholder="Press keys…"
                onBlur={() => setRecording(null)}
                onKeyDown={(e) => {
                  e.preventDefault()
                  e.stopPropagation()
                  if (e.key === 'Escape') return setRecording(null)
                  const combo = eventToShortcut(e)
                  if (!/^(Mod|Alt)/.test(combo) || /(Control|Alt|Meta|Shift)$/.test(combo)) return
                  setRecording(null)
                  void save({ global_shortcut: accelerator(combo) })
                }}
              />
            ) : (
              <>
                {prefs.global_shortcut && <Kbd>{prefs.global_shortcut.replace('CommandOrControl', isMac ? 'Cmd' : 'Ctrl')}</Kbd>}
                <Btn size="sm" variant="ghost" onClick={() => setRecording('global')}>
                  {prefs.global_shortcut ? 'Change' : 'Set'}
                </Btn>
                {prefs.global_shortcut && (
                  <Btn size="sm" variant="ghost" onClick={() => save({ global_shortcut: '' })}>
                    Off
                  </Btn>
                )}
              </>
            )}
          </Row>
        </Card>

        <BrowserCard />

        <Card title="Keyboard shortcuts">
          {allCommands()
            .filter((c) => !c.id.startsWith('page:') || shortcutFor(c.id))
            .map((c) => (
              <Row key={c.id} title={c.label}>
                {recording === c.id ? (
                  <input
                    autoFocus
                    aria-label={`New shortcut for ${c.label}`}
                    className={cx(inputCls, '!w-40')}
                    placeholder="Press keys…"
                    onBlur={() => setRecording(null)}
                    onKeyDown={(e) => {
                      e.preventDefault()
                      e.stopPropagation()
                      if (e.key === 'Escape') return setRecording(null)
                      const combo = eventToShortcut(e)
                      if (!/^(Mod|Alt|F\d)/.test(combo) || /(Control|Alt|Meta|Shift)$/.test(combo)) return
                      void setUi({ shortcuts: { ...shortcuts, [c.id]: combo } })
                      setRecording(null)
                    }}
                  />
                ) : (
                  <>
                    {shortcutFor(c.id) && <Kbd>{formatShortcut(shortcutFor(c.id))}</Kbd>}
                    <Btn size="sm" variant="ghost" onClick={() => setRecording(c.id)}>
                      Change
                    </Btn>
                  </>
                )}
              </Row>
            ))}
          {Object.keys(shortcuts).length > 0 && (
            <Btn size="sm" variant="ghost" onClick={() => setUi({ shortcuts: {} })}>
              Restore defaults
            </Btn>
          )}
        </Card>
      </div>
    </Page>
  )
}

function BrowserCard() {
  const vault = useApp((s) => s.vault)
  // A new overview also follows a browser being connected.
  const overview = useApp((s) => s.overview)
  const [status, setStatus] = useState<BrowserStatus | null>(null)
  const load = () => run(async () => setStatus(await api.browserGet()))
  useEffect(() => void load(), [overview])
  if (!status) return null

  const turn = async (on: boolean) => {
    if (!on) await run(() => api.browserSet(false, null, null))
    else {
      if (!overview) return toast('Unlock a vault first: its password confirms this change.', 'error')
      const auth = await askAuth('Turn on browser integration')
      if (!auth) return
      await run(() => api.browserSet(true, vault, auth))
    }
    await load()
  }

  const steps = [
    ...status.browsers.map((b) => <BrowserSteps key={b.name} browser={b} os={status.os} />),
    status.browsers.some((b) => b.firefox) && <FirefoxSigning key="signing" />,
  ]
  return (
    <Card title="Browser extension">
      <Row
        title="Browser integration"
        hint={
          status.available
            ? 'Lets the Simple Vault extension fill and save logins while a vault is unlocked. Turn it on, then add the extension to your browser with the steps below.'
            : 'Not available in the Flatpak of Simple Vault: a browser cannot start it.'
        }
      >
        {status.available && <Switch label="Browser integration" checked={status.enabled} onChange={(on) => void turn(on)} />}
      </Row>
      {status.pairings.map((p) => (
        <Row key={p.token} title={`Connected: ${p.name}`} hint={`Since ${date(p.added)}`}>
          <Btn size="sm" variant="ghost" onClick={() => void run(() => api.browserUnpair(p.token)).then(load)}>
            Disconnect
          </Btn>
        </Row>
      ))}
      {status.enabled &&
        (!steps.length ? (
          <Row
            title="No browser found"
            hint={`Install Chromium, Chrome, Brave, Edge or Firefox and start it once, then open this page again.${status.os === 'linux' ? ' Chromium installed as Snap cannot reach the app.' : ''}`}
          />
        ) : status.pairings.length ? (
          <details className="py-2.5">
            <summary className="cursor-pointer text-[13px] font-medium">Add the extension to another browser</summary>
            {steps}
          </details>
        ) : (
          steps
        ))}
    </Card>
  )
}

/** Where Mozilla's signed copy of the extension is published, with each release. */
const FIREFOX_DOWNLOAD = 'https://github.com/fleetwoodjohnr/simple-vault/releases/latest/download/simple-vault.xpi'

/** How to get to the extension's folder in each system's file picker. */
const PICKER = {
  linux: 'The folder is hidden: press Ctrl+L in the picker, paste the folder, and press Enter.',
  macos: 'The folder is hidden: press Cmd+Shift+G in the picker, paste the folder, press Enter, then Select.',
  windows: 'Paste the folder into the “Folder” box of the picker, press Enter, then Select Folder.',
}

/** The steps for adding the extension to one browser. Chromium's engine loads the copy the app
 * keeps up to date; Firefox only keeps a copy signed by Mozilla. */
function BrowserSteps({ browser: b, os }: { browser: BrowserSetup; os: BrowserStatus['os'] }) {
  const copy = (text: string) => run(async () => copied(await api.copyText(text)))
  return (
    <div className="border-b border-border py-2.5 last:border-0">
      <p className="text-[13px] font-medium">Add the extension to {b.name}</p>
      <ol className="mt-1.5 list-decimal space-y-1 pl-5 text-[12.5px] leading-relaxed text-text-2">
        {b.firefox ? (
          <>
            <li>
              Download <b>simple-vault.xpi</b>: paste the download address into any browser.
            </li>
            <li>
              Open <code className="select-text">{b.page}</code> in Firefox, press the gear button, choose <b>Install Add-on From File</b> and pick the file. Firefox keeps it and updates it.
            </li>
          </>
        ) : (
          <>
            <li>
              Open <code className="select-text">{b.page}</code> in {b.name} (paste it into the address bar) and turn on <b>Developer mode</b>.
            </li>
            <li>
              Press <b>Load unpacked</b>. {PICKER[os]}
            </li>
          </>
        )}
        <li>
          Click the Simple Vault button in the browser's toolbar (pin it from the puzzle-piece menu), press <b>Connect</b>, then press <b>Allow</b> here if the codes match.
        </li>
      </ol>
      <div className="mt-2 flex items-center gap-2">
        <Btn size="sm" variant="ghost" onClick={() => copy(b.page)}>
          Copy address
        </Btn>
        <Btn size="sm" variant="ghost" onClick={() => copy(b.firefox ? FIREFOX_DOWNLOAD : b.folder)}>
          {b.firefox ? 'Copy download address' : 'Copy folder'}
        </Btn>
        <code className="min-w-0 select-text truncate text-[11.5px] text-text-3" title={b.firefox ? FIREFOX_DOWNLOAD : b.folder}>
          {b.firefox ? FIREFOX_DOWNLOAD : b.folder}
        </code>
      </div>
    </div>
  )
}

const MOZILLA_KEY_PAGE = 'https://addons.mozilla.org/developers/addon/api/key/'

/** Signing your own copy of the Firefox extension, with a key from your own Mozilla account. */
function FirefoxSigning() {
  const vault = useApp((s) => s.vault)
  const unlocked = useApp((s) => !!s.overview)
  const [saved, setSaved] = useState<string | null>(null)
  const [replacing, setReplacing] = useState(false)
  const [issuer, setIssuer] = useState('')
  const [secret, setSecret] = useState('')
  const [busy, setBusy] = useState(false)
  const [file, setFile] = useState('')
  useEffect(() => {
    setSaved(null)
    if (vault && unlocked) void run(async () => setSaved(await api.firefoxKey(vault)))
  }, [vault, unlocked])
  const copy = (text: string) => run(async () => copied(await api.copyText(text)))
  const entering = !saved || replacing

  const sign = async () => {
    if (!vault) return
    setBusy(true)
    setFile('')
    await run(async () => {
      setFile(await api.firefoxSign(vault, entering ? issuer : null, entering ? secret : null))
      setReplacing(false)
      setSecret('')
    })
    // The key is kept even when signing fails.
    await run(async () => setSaved(await api.firefoxKey(vault)))
    setBusy(false)
  }

  return (
    <details className="py-2.5">
      <summary className="cursor-pointer text-[13px] font-medium">Sign your own Firefox extension</summary>
      <p className="mt-1.5 text-[12.5px] leading-relaxed text-text-2">
        You do not need this: the ready-made file above works. With it, Mozilla signs a copy under your own account. Your copy does not update itself, so sign it again after Simple Vault updates.
      </p>
      {!unlocked ? (
        <p className="mt-1.5 text-[12.5px] text-text-2">Unlock a vault first: your key is kept in it.</p>
      ) : (
        <>
          {entering ? (
            <>
              <ol className="mt-1.5 list-decimal space-y-1 pl-5 text-[12.5px] leading-relaxed text-text-2">
                <li>
                  Open <code className="select-text">{MOZILLA_KEY_PAGE}</code> in a browser and sign in, or create a free account.{' '}
                  <Btn size="sm" variant="ghost" onClick={() => copy(MOZILLA_KEY_PAGE)}>
                    Copy address
                  </Btn>
                </li>
                <li>Accept the add-on agreement if it asks, then press <b>Generate new credentials</b>.</li>
                <li>Paste the two values here. The secret is shown only once on Mozilla's page. Both are saved in this vault.</li>
              </ol>
              <div className="mt-2 flex flex-col gap-2">
                <input className={inputCls} aria-label="JWT issuer" placeholder="JWT issuer (user:…)" autoComplete="off" spellCheck={false} value={issuer} onChange={(e) => setIssuer(e.target.value)} />
                <input className={inputCls} type="password" aria-label="JWT secret" placeholder="JWT secret" autoComplete="off" value={secret} onChange={(e) => setSecret(e.target.value)} />
              </div>
            </>
          ) : (
            <p className="mt-1.5 text-[12.5px] text-text-2">
              Using the key saved in this vault (<code className="select-text">{saved}</code>).{' '}
              <Btn size="sm" variant="ghost" onClick={() => setReplacing(true)}>
                Replace key
              </Btn>
            </p>
          )}
          <div className="mt-2 flex items-center gap-2">
            <Btn size="sm" variant="primary" disabled={busy || (entering && !(issuer && secret))} onClick={() => void sign()}>
              {busy ? 'Waiting for Mozilla…' : 'Sign'}
            </Btn>
            <span className="text-[11.5px] text-text-3">Sends the extension's code to Mozilla. Takes a few minutes.</span>
          </div>
          {file && (
            <p role="status" className="mt-2 text-[12.5px] leading-relaxed text-text-2">
              Signed: <code className="select-text">{file}</code>. In Firefox open <code className="select-text">about:addons</code>, press the gear button, choose <b>Install Add-on From File</b> and pick it.
            </p>
          )}
        </>
      )}
    </details>
  )
}
