// Password health for the current vault. Computed on this computer; the breach check is the one
// exception and only runs when asked.

import { useEffect, useState } from 'react'
import { api } from '../lib/ipc'
import { plural } from '../lib/format'
import type { Breached, Finding, Issue } from '../lib/types'
import { Btn } from '../ui'
import { Card } from '../app/shared'
import { confirm, go, run, runOp, set, useApp } from '../app/store'

const ISSUES: [Issue, string][] = [
  ['weak', 'Weak passwords'],
  ['reused', 'Reused passwords'],
  ['duplicate', 'Duplicate records'],
  ['expired', 'Expired'],
  ['expiring', 'Expiring soon'],
  ['old', 'Due for a change'],
  ['insecure-site', 'Unencrypted websites'],
  ['no-code', 'No one-time code (information)'],
]

const open = (id: string) => {
  go('all')
  set({ focus: id })
}

function Group({ title, rows }: { title: string; rows: { id: string; title: string; detail: string }[] }) {
  return (
    <details className="border-b border-border py-1.5 last:border-0">
      <summary className="cursor-pointer text-[12.5px] font-medium">
        {title} ({rows.length})
      </summary>
      <ul className="mt-1">
        {rows.map((r) => (
          <li key={r.id}>
            <button type="button" className="flex w-full items-baseline gap-2 rounded px-2 py-1 text-left text-[12.5px] hover:bg-hover" onClick={() => open(r.id)}>
              <span className="max-w-48 shrink-0 truncate">{r.title}</span>
              <span className="min-w-0 flex-1 truncate text-text-3" title={r.detail}>
                {r.detail}
              </span>
            </button>
          </li>
        ))}
      </ul>
    </details>
  )
}

export function Health({ vault }: { vault: string }) {
  const items = useApp((s) => s.items)
  const [findings, setFindings] = useState<Finding[] | null>(null)
  const [breached, setBreached] = useState<Breached[] | null>(null)
  useEffect(() => setBreached(null), [vault])
  useEffect(() => {
    void run(async () => setFindings(await api.healthCheck(vault)))
  }, [vault, items])

  const breaches = async () => {
    const ok = await confirm(
      'Check for breached passwords?',
      'For each password, the first five characters of its SHA-1 fingerprint are sent to haveibeenpwned.com, which answers with every known breached fingerprint starting that way. The comparison happens here: neither a password nor its full fingerprint leaves this computer. The service does see your IP address.',
      'Check now'
    )
    if (!ok) return
    const found = await runOp('Checking known breaches', (op) => api.healthBreaches(vault, op))
    if (found) setBreached(found)
  }

  return (
    <Card title="Password health" actions={<Btn size="sm" onClick={() => run(breaches)}>Check for known breaches…</Btn>}>
      {breached && (
        <div role="status">
          {breached.length ? (
            <Group title="Found in known breaches: change these" rows={breached.map((b) => ({ id: b.id, title: b.title, detail: `Seen ${plural(b.count, 'time')} in breaches` }))} />
          ) : (
            <p className="py-1 text-[12.5px] text-success">None of these passwords appear in known breaches.</p>
          )}
        </div>
      )}
      {findings?.length === 0 && <p className="text-[12.5px] text-text-2">No problems found.</p>}
      {ISSUES.map(([issue, title]) => {
        const rows = findings?.filter((f) => f.issue === issue) ?? []
        return rows.length ? <Group key={issue} title={title} rows={rows} /> : null
      })}
    </Card>
  )
}
