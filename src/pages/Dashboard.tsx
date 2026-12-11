// Only ever rendered for an unlocked vault. Widgets can be reordered and hidden.

import { useState, type ReactNode } from 'react'
import { AlertTriangle, ArrowDown, ArrowUp, Eye, EyeOff, SlidersHorizontal } from 'lucide-react'
import { bytes, date, dateTime, kdfText } from '../lib/format'
import { Btn, IconBtn } from '../ui'
import { Card, Page } from '../app/shared'
import { currentVault, go, set, setUi, useApp } from '../app/store'
import { useAdvice } from './Security'

export function Dashboard() {
  const overview = useApp((s) => s.overview)
  const vault = useApp(currentVault)
  const info = useApp((s) => s.info)!
  const items = useApp((s) => s.items)
  const nodes = useApp((s) => s.nodes)
  const advice = useAdvice()
  const [customize, setCustomize] = useState(false)
  if (!overview || !vault) return null

  const live = items.filter((i) => !i.trashed)
  const open = (id: string, page: 'all' | 'folders') => set({ page, focus: id })
  const list = (rows: { id: string; label: string; hint: string; page: 'all' | 'folders' }[]) =>
    rows.length ? (
      <ul>
        {rows.map((r) => (
          <li key={r.id}>
            <button className="flex w-full justify-between gap-3 rounded px-1 py-1 text-left text-[13px] hover:bg-hover" onClick={() => open(r.id, r.page)}>
              <span className="truncate">{r.label}</span>
              <span className="shrink-0 text-[11.5px] text-text-3">{r.hint}</span>
            </button>
          </li>
        ))}
      </ul>
    ) : (
      <p className="text-[12.5px] text-text-3">Nothing yet.</p>
    )

  const stat = (label: string, value: ReactNode, page: Parameters<typeof go>[0]) => (
    <button className="rounded-lg p-1 text-left hover:bg-hover" onClick={() => go(page)}>
      <span className="block text-[20px] font-semibold tabular-nums">{value}</span>
      <span className="text-[11.5px] text-text-3">{label}</span>
    </button>
  )

  const widgets: Record<string, { title: string; body: ReactNode }> = {
    totals: {
      title: 'In this vault',
      body: (
        <div className="grid grid-cols-3 gap-2">
          {stat('Records', overview.records, 'all')}
          {stat('Passwords', overview.passwords, 'passwords')}
          {stat('Files', overview.files, 'files')}
          {stat('Folders', overview.folders, 'folders')}
          {stat('Encrypted storage', bytes(overview.disk), 'files')}
          {stat('Vaults', info.vaults.length, 'vaults')}
        </div>
      ),
    },
    advice: {
      title: 'Recommendations',
      body: advice.length ? (
        <ul className="space-y-1.5">
          {advice.map((a) => (
            <li key={a.text} className="flex items-start gap-2 text-[13px]">
              <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-warn" />
              <span className="flex-1">{a.text}</span>
              {a.action && (
                <Btn size="sm" variant="ghost" onClick={a.action.run}>
                  {a.action.label}
                </Btn>
              )}
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-[12.5px] text-text-3">Nothing to suggest.</p>
      ),
    },
    accessed: {
      title: 'Recently used',
      body: list(
        live.filter((i) => i.accessed).sort((a, b) => b.accessed - a.accessed).slice(0, 6).map((i) => ({ id: i.id, label: i.title, hint: date(i.accessed), page: 'all' }))
      ),
    },
    modified: {
      title: 'Recently modified',
      body: list(
        [
          ...live.map((i) => ({ id: i.id, label: i.title, at: i.modified, page: 'all' as const })),
          ...nodes.filter((n) => !n.trashed && !n.dir).map((n) => ({ id: n.id, label: n.name, at: n.modified, page: 'folders' as const })),
        ]
          .sort((a, b) => b.at - a.at)
          .slice(0, 6)
          .map((x) => ({ ...x, hint: date(x.at) }))
      ),
    },
    backup: {
      title: 'Backup',
      body: (
        <p className="text-[13px]">
          {vault.backup.last ? `Last backup ${dateTime(vault.backup.last)}.` : 'Never backed up.'}{' '}
          {vault.backup.every_hours && vault.backup.dir ? `Automatic every ${vault.backup.every_hours} h.` : 'Automatic backups are off.'}
        </p>
      ),
    },
    encryption: {
      title: 'Encryption',
      body: (
        <p className="text-[13px] leading-relaxed">
          {overview.cipher}
          <br />
          <span className="text-text-3">{overview.kdf && kdfText(overview.kdf)}</span>
        </p>
      ),
    },
  }

  const saved = info.ui?.widgets
  const order = [...(saved?.order ?? []).filter((id) => id in widgets), ...Object.keys(widgets).filter((id) => !saved?.order.includes(id))]
  const hidden = saved?.hidden ?? []
  const move = (id: string, by: number) => {
    const next = [...order]
    const i = next.indexOf(id)
    const j = i + by
    if (j < 0 || j >= next.length) return
    ;[next[i], next[j]] = [next[j], next[i]]
    void setUi({ widgets: { order: next, hidden } })
  }

  return (
    <Page
      title="Dashboard"
      subtitle={vault.name}
      actions={
        <Btn variant={customize ? 'primary' : 'secondary'} onClick={() => setCustomize(!customize)}>
          <SlidersHorizontal className="size-3.5" /> {customize ? 'Done' : 'Customize'}
        </Btn>
      }
    >
      <div className="grid grid-cols-[repeat(auto-fill,minmax(340px,1fr))] items-start gap-3">
        {order
          .filter((id) => customize || !hidden.includes(id))
          .map((id) => (
            <Card
              key={id}
              title={widgets[id].title}
              className={hidden.includes(id) ? 'opacity-50' : undefined}
              actions={
                customize && (
                  <span className="flex">
                    <IconBtn label="Move up" size="sm" onClick={() => move(id, -1)}>
                      <ArrowUp className="size-3.5" />
                    </IconBtn>
                    <IconBtn label="Move down" size="sm" onClick={() => move(id, 1)}>
                      <ArrowDown className="size-3.5" />
                    </IconBtn>
                    <IconBtn
                      label={hidden.includes(id) ? 'Show widget' : 'Hide widget'}
                      size="sm"
                      onClick={() => setUi({ widgets: { order, hidden: hidden.includes(id) ? hidden.filter((h) => h !== id) : [...hidden, id] } })}
                    >
                      {hidden.includes(id) ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
                    </IconBtn>
                  </span>
                )
              }
            >
              {widgets[id].body}
            </Card>
          ))}
      </div>
    </Page>
  )
}
