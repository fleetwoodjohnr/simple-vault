import { useState } from 'react'
import { ArchiveRestore, Download, FolderOpen, Lock, LockOpen, MoreHorizontal, Plus, Save, Trash2 } from 'lucide-react'
import { api } from '../lib/ipc'
import { dateTime } from '../lib/format'
import type { VaultStatus } from '../lib/types'
import { Btn, IconBtn, Menu, MenuContent, MenuItem, MenuSep, MenuTrigger, Modal, cx, inputCls } from '../ui'
import { Card, Page, Row } from '../app/shared'
import { confirm, go, mutate, refresh, run, runOp, selectVault, set, toast, useApp } from '../app/store'

const COLORS = ['', '#a21caf', '#2563eb', '#0e7490', '#15803d', '#b45309', '#dc2626']

export function Vaults() {
  const info = useApp((s) => s.info)!
  const [backup, setBackup] = useState<VaultStatus | null>(null)
  const add = () =>
    run(async () => {
      const p = await api.pick('open', 'Open an existing vault', 'vault')
      if (!p) return
      await selectVault(await api.vaultAdd(p.token))
    })
  return (
    <Page
      title="Vaults"
      subtitle="Each vault has its own password, encryption and settings. Locked vaults are never read."
      actions={
        <>
          <Btn onClick={add}>
            <FolderOpen className="size-3.5" /> Add existing…
          </Btn>
          <Btn onClick={() => set({ dialog: { kind: 'sync-download' } })}>Download a synced vault…</Btn>
          <Btn onClick={() => set({ dialog: { kind: 'restore' } })}>
            <ArchiveRestore className="size-3.5" /> Restore backup…
          </Btn>
          <Btn variant="primary" onClick={() => set({ dialog: { kind: 'new-vault' } })}>
            <Plus className="size-3.5" /> New vault
          </Btn>
        </>
      }
    >
      <div className="grid grid-cols-[repeat(auto-fill,minmax(320px,1fr))] gap-3">
        {info.vaults.map((v) => (
          <Card key={v.id}>
            <div className="flex items-start gap-3">
              <span className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-hover" style={{ color: v.color || 'var(--accent)' }}>
                {v.unlocked ? <LockOpen className="size-4" /> : <Lock className="size-4" />}
              </span>
              <div className="min-w-0 flex-1">
                <p className="truncate text-[14px] font-semibold">{v.name}</p>
                <p className="truncate font-mono text-[11px] text-text-3" title={v.path}>
                  {v.path}
                </p>
                <p className={cx('mt-0.5 text-[11.5px]', v.available ? 'text-text-3' : 'text-danger')}>
                  {!v.available ? 'Not available' : v.unlocked ? 'Unlocked' : 'Locked'}
                  {info.prefs.default_vault === v.id && ' · default'}
                  {v.backup.last ? ` · backed up ${dateTime(v.backup.last)}` : ' · never backed up'}
                </p>
              </div>
              <Menu>
                <MenuTrigger asChild>
                  <IconBtn label={`Options for ${v.name}`}>
                    <MoreHorizontal className="size-4" />
                  </IconBtn>
                </MenuTrigger>
                <MenuContent align="end">
                  <MenuItem onSelect={() => mutate(() => api.setPrefs({ ...info.prefs, default_vault: v.id }))}>Make default</MenuItem>
                  <div className="flex gap-1 px-2.5 py-1">
                    {COLORS.map((c) => (
                      <button
                        key={c}
                        aria-label={c ? `Color ${c}` : 'Default color'}
                        className="size-4 rounded-full border border-border-strong"
                        style={{ background: c || 'var(--panel)' }}
                        onClick={() => mutate(() => api.vaultStyle(v.id, c, v.icon))}
                      />
                    ))}
                  </div>
                  <MenuSep />
                  <MenuItem
                    icon={<Trash2 className="size-3.5" />}
                    onSelect={() =>
                      run(async () => {
                        if (await confirm('Remove from the list?', `The vault files stay in ${v.path}. Add it again at any time.`, 'Remove')) await mutate(() => api.vaultForget(v.id))
                      })
                    }
                  >
                    Remove from list
                  </MenuItem>
                </MenuContent>
              </Menu>
            </div>
            <div className="mt-3 flex gap-2">
              {v.unlocked ? (
                <>
                  <Btn size="sm" onClick={() => mutate(() => api.vaultLock(v.id))}>
                    <Lock className="size-3.5" /> Lock
                  </Btn>
                  <Btn size="sm" onClick={() => setBackup(v)}>
                    <Save className="size-3.5" /> Back up…
                  </Btn>
                </>
              ) : (
                <Btn
                  size="sm"
                  variant="primary"
                  disabled={!v.available}
                  onClick={async () => {
                    await selectVault(v.id)
                    go('dashboard')
                  }}
                >
                  Unlock…
                </Btn>
              )}
              {v.unlocked && (
                <Btn
                  size="sm"
                  variant="ghost"
                  onClick={async () => {
                    await selectVault(v.id)
                    go('dashboard')
                  }}
                >
                  <Download className="size-3.5" /> Open
                </Btn>
              )}
            </div>
          </Card>
        ))}
      </div>
      {backup && <BackupDialog vault={info.vaults.find((v) => v.id === backup.id) ?? backup} onClose={() => setBackup(null)} />}
    </Page>
  )
}

export function BackupDialog({ vault, onClose }: { vault: VaultStatus; onClose: () => void }) {
  const [every, setEvery] = useState(vault.backup.every_hours)
  const [keep, setKeep] = useState(vault.backup.keep)

  const now = (incremental: boolean) =>
    run(async () => {
      const dest = incremental
        ? await api.pick('folder', 'Where to keep incremental backups')
        : await api.pick('save', 'Save a full backup', 'backup', `${vault.name} ${new Date().toISOString().slice(0, 10)}.svbackup`)
      if (!dest) return
      const made = await runOp('Backing up', (op) => api.backupNow(vault.id, dest.token, incremental, op))
      if (made) toast(`Backed up to ${made}`, 'success')
    })

  const savePlan = (folder: number | null, hours: number, count: number) => mutate(() => api.backupPlanSet(vault.id, folder, hours, count))

  return (
    <Modal open onOpenChange={onClose} title={`Back up ${vault.name}`} description="Backups stay encrypted with the vault's password at the time they are made." width={520}>
      <Row title="Full backup" hint="One .svbackup file with everything.">
        <Btn variant="primary" onClick={() => now(false)}>
          Save…
        </Btn>
      </Row>
      <Row title="Incremental backup" hint="A folder that only gains what changed, with history.">
        <Btn onClick={() => now(true)}>Choose folder…</Btn>
      </Row>
      <Row title="Automatic backups" hint={vault.backup.dir ? vault.backup.dir : 'Choose a folder, ideally on another drive. Runs while the vault is unlocked.'}>
        <Btn
          onClick={() =>
            run(async () => {
              const p = await api.pick('folder', 'Folder for automatic backups')
              if (p) await savePlan(p.token, every || 24, keep || 10)
              if (p) setEvery(every || 24)
              await refresh()
            })
          }
        >
          Folder…
        </Btn>
      </Row>
      <Row title="Every (hours, 0 = off)">
        <input
          aria-label="Backup interval in hours"
          type="number"
          min={0}
          className={cx(inputCls, '!w-24')}
          value={every}
          onChange={(e) => setEvery(Math.max(0, Math.trunc(Number(e.target.value)) || 0))}
          onBlur={() => savePlan(null, every, keep)}
        />
      </Row>
      <Row title="Snapshots to keep (0 = all)">
        <input
          aria-label="Snapshots to keep"
          type="number"
          min={0}
          className={cx(inputCls, '!w-24')}
          value={keep}
          onChange={(e) => setKeep(Math.max(0, Math.trunc(Number(e.target.value)) || 0))}
          onBlur={() => savePlan(null, every, keep)}
        />
      </Row>
    </Modal>
  )
}
