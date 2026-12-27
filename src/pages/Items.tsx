// Records: list or grid on the left, the selected record on the right.

import { useEffect, useMemo, useState } from 'react'
import {
  ArrowDownUp, ArrowLeftRight, Copy, ExternalLink, Eye, EyeOff, Grid3x3, KeyRound, List, Paperclip, Pencil, Plus, QrCode, RefreshCw, Star, Tags, Trash2, Undo2, User, X,
} from 'lucide-react'
import { api, isCmdError } from '../lib/ipc'
import { bytes, date, dateTime } from '../lib/format'
import type { Auth, Code, Detail, FieldKind, ItemInput, ItemKind, Summary } from '../lib/types'
import { Btn, CtxContent, CtxItem, CtxMenu, CtxSep, CtxTrigger, Field, IconBtn, Menu, MenuContent, MenuItem, MenuTrigger, Modal, cx, inputCls } from '../ui'
import { DEFAULTS, GeneratorBody } from '../app/Dialogs'
import { PAGES, defaultKind, pageFilter } from '../app/pages'
import { Empty, Page, PasswordInput, StrengthMeter } from '../app/shared'
import { askText, authIfAsked, choose, confirm, copied, get, mutate, run, runOp, set, setUi, toast, useApp, withAuth, type Page as PageId } from '../app/store'

type Sort = 'title' | 'modified' | 'created' | 'kind'
const SORTS: Record<Sort, (a: Summary, b: Summary) => number> = {
  title: (a, b) => a.title.localeCompare(b.title),
  modified: (a, b) => b.modified - a.modified,
  created: (a, b) => b.created - a.created,
  kind: (a, b) => a.kind.localeCompare(b.kind) || a.title.localeCompare(b.title),
}

const host = (url: string) => {
  try {
    return new URL(url.includes('://') ? url : `https://${url}`).host
  } catch {
    return url
  }
}

export const kindLabel = (k: ItemKind) => get().info?.kinds.find((x) => x.kind === k)?.label ?? k

export function Items({ page }: { page: PageId }) {
  const items = useApp((s) => s.items)
  const vault = useApp((s) => s.vault)!
  const info = useApp((s) => s.info)!
  const focus = useApp((s) => s.focus)
  const request = useApp((s) => s.request)
  const [filter, setFilter] = useState('')
  const [tag, setTag] = useState('')
  const [category, setCategory] = useState('')
  const [sort, setSort] = useState<Sort>(page === 'recent' ? 'modified' : 'title')
  const [selected, setSelected] = useState<string[]>([])
  const [editing, setEditing] = useState<{ detail: Detail | null; kind: ItemKind } | null>(null)
  const grid = info.ui?.view === 'grid'
  const trash = page === 'trash'
  const wide = !grid && selected.length !== 1

  const inPage = useMemo(() => items.filter(pageFilter(page)), [items, page])
  const tags = useMemo(() => [...new Set(inPage.flatMap((i) => i.tags))].sort(), [inPage])
  const categories = useMemo(() => [...new Set(inPage.map((i) => i.category).filter(Boolean))].sort(), [inPage])
  const shown = useMemo(() => {
    const q = filter.toLowerCase()
    const out = inPage
      .filter((i) => (!tag || i.tags.includes(tag)) && (!category || i.category === category))
      .filter((i) => !q || [i.title, i.subtitle, i.url, i.category, ...i.tags].some((s) => s.toLowerCase().includes(q)))
      .sort(SORTS[sort])
    return page === 'recent' ? out.slice(0, 50) : out
  }, [inPage, filter, tag, category, sort, page])

  useEffect(() => {
    if (focus && items.some((i) => i.id === focus)) setSelected([focus])
  }, [focus, items])
  useEffect(() => {
    if (request !== 'new') return
    set({ request: null })
    setEditing({ detail: null, kind: defaultKind[page] ?? 'login' })
  }, [request])
  // Forget a selection that is no longer listed.
  useEffect(() => setSelected((s) => s.filter((id) => inPage.some((i) => i.id === id))), [inPage])

  const click = (id: string, e: React.MouseEvent) => {
    if (e.ctrlKey || e.metaKey) setSelected(selected.includes(id) ? selected.filter((x) => x !== id) : [...selected, id])
    else if (e.shiftKey && selected.length) {
      const a = shown.findIndex((i) => i.id === selected[0])
      const b = shown.findIndex((i) => i.id === id)
      setSelected(shown.slice(Math.min(a, b), Math.max(a, b) + 1).map((i) => i.id))
    } else setSelected([id])
  }

  const copyMain = (id: string, which: 'password' | 'username') =>
    run(async () => {
      const seconds = await withAuth(`Copy ${which}`, (auth) => api.itemCopyMain(vault, id, which, auth))
      if (seconds !== undefined) copied(seconds, `${which === 'password' ? 'Password' : 'Username'} copied`)
    })
  // Like KeePassXC: Ctrl+C on a selected record copies its password, Ctrl+Shift+C its username. Text
  // that is selected, and any field, keep the ordinary copy.
  useEffect(() => {
    if (trash || editing) return
    const on = (e: KeyboardEvent) => {
      if (e.repeat || e.isComposing || e.altKey || !(e.ctrlKey || e.metaKey) || e.key.toLowerCase() !== 'c') return
      if (selected.length !== 1 || getSelection()?.toString()) return
      if ((e.target as HTMLElement | null)?.closest?.('input, textarea, select, [role=dialog], [role=menu], [contenteditable]')) return
      e.preventDefault()
      void copyMain(selected[0], e.shiftKey ? 'username' : 'password')
    }
    document.addEventListener('keydown', on)
    return () => document.removeEventListener('keydown', on)
  }, [selected, trash, editing, vault])
  const arrow = (e: React.KeyboardEvent, id: string) => {
    const step = e.key === 'ArrowDown' ? 1 : e.key === 'ArrowUp' ? -1 : 0
    if (!step || e.ctrlKey || e.metaKey || e.altKey) return
    const next = shown[shown.findIndex((i) => i.id === id) + step]
    e.preventDefault()
    if (!next) return
    setSelected([next.id])
    ;(e.currentTarget.closest('ul')?.querySelector(`[data-id="${next.id}"]`) as HTMLElement | null)?.focus()
  }

  const remove = async (ids: string[]) => {
    if (!trash) return mutate(() => api.itemTrash(vault, ids, true))
    if (await confirm('Delete permanently?', `${ids.length} record(s) cannot be recovered afterwards, except from a backup.`, 'Delete', true)) await mutate(() => api.itemPurge(vault, ids))
  }
  const tagSelected = async () => {
    const t = await askText('Add tag', 'Tag')
    if (t) await mutate(() => api.itemBulk(vault, selected, { add_tags: [t] }))
  }
  const categorize = async () => {
    const c = await askText('Set category', 'Category')
    if (c) await mutate(() => api.itemBulk(vault, selected, { category: c }))
  }
  const transfer = async (moving: boolean) => {
    const others = info.vaults.filter((v) => v.unlocked && v.id !== vault)
    if (!others.length) return toast('Unlock the destination vault first')
    const to = await choose(moving ? 'Move to vault' : 'Copy to vault', others.map((v) => ({ value: v.id, label: v.name })))
    if (!to) return
    const auth = await authIfAsked(moving ? 'Move records' : 'Copy records')
    if (auth === undefined) return
    await runOp(moving ? 'Moving' : 'Copying', (op) => api.transfer(vault, to, selected, [], moving, op, auth))
  }

  const actions = (ids: string[]) => (
    <>
      {trash ? (
        <CtxItem icon={<Undo2 className="size-3.5" />} onSelect={() => mutate(() => api.itemTrash(vault, ids, false))}>
          Restore
        </CtxItem>
      ) : (
        <>
          <CtxItem icon={<Star className="size-3.5" />} onSelect={() => mutate(() => api.itemBulk(vault, ids, { favorite: !items.find((i) => i.id === ids[0])?.favorite }))}>
            Toggle favorite
          </CtxItem>
          <CtxItem icon={<Tags className="size-3.5" />} onSelect={() => run(tagSelected)}>
            Add tag…
          </CtxItem>
          <CtxItem onSelect={() => run(categorize)}>Set category…</CtxItem>
          <CtxItem icon={<Copy className="size-3.5" />} onSelect={() => mutate(() => api.itemDuplicate(vault, ids[0]))}>
            Duplicate
          </CtxItem>
          <CtxItem onSelect={() => run(() => transfer(false))}>Copy to another vault…</CtxItem>
          <CtxItem onSelect={() => run(() => transfer(true))}>Move to another vault…</CtxItem>
          <CtxItem onSelect={() => set({ dialog: { kind: 'export', items: ids } })}>Export…</CtxItem>
        </>
      )}
      <CtxSep />
      <CtxItem icon={<Trash2 className="size-3.5" />} onSelect={() => run(() => remove(ids))}>
        {trash ? 'Delete permanently' : 'Move to Trash'}
      </CtxItem>
    </>
  )

  const title = PAGES.find((p) => p.id === page)!.label
  return (
    <Page
      flush
      title={title}
      subtitle={`${shown.length} record${shown.length === 1 ? '' : 's'}${selected.length > 1 ? ` · ${selected.length} selected` : ''}`}
      actions={
        <>
          <input aria-label={`Filter ${title}`} className={cx(inputCls, '!w-48')} placeholder="Filter" value={filter} onChange={(e) => setFilter(e.target.value)} />
          {tags.length > 0 && (
            <select aria-label="Tag" className={cx(inputCls, '!w-auto')} value={tag} onChange={(e) => setTag(e.target.value)}>
              <option value="">All tags</option>
              {tags.map((t) => (
                <option key={t}>{t}</option>
              ))}
            </select>
          )}
          {categories.length > 0 && (
            <select aria-label="Category" className={cx(inputCls, '!w-auto')} value={category} onChange={(e) => setCategory(e.target.value)}>
              <option value="">All categories</option>
              {categories.map((t) => (
                <option key={t}>{t}</option>
              ))}
            </select>
          )}
          <Menu>
            <MenuTrigger asChild>
              <IconBtn label="Sort">
                <ArrowDownUp className="size-4" />
              </IconBtn>
            </MenuTrigger>
            <MenuContent align="end">
              {(['title', 'modified', 'created', 'kind'] as Sort[]).map((s) => (
                <MenuItem key={s} onSelect={() => setSort(s)}>
                  By {s}
                  {sort === s ? ' ✓' : ''}
                </MenuItem>
              ))}
            </MenuContent>
          </Menu>
          <IconBtn label={grid ? 'Show as list' : 'Show as grid'} onClick={() => setUi({ view: grid ? 'list' : 'grid' })}>
            {grid ? <List className="size-4" /> : <Grid3x3 className="size-4" />}
          </IconBtn>
          {!trash && (
            <Menu>
              <MenuTrigger asChild>
                <IconBtn label="Import and export">
                  <ArrowLeftRight className="size-4" />
                </IconBtn>
              </MenuTrigger>
              <MenuContent align="end">
                <MenuItem onSelect={() => set({ dialog: { kind: 'import' } })}>Import…</MenuItem>
                <MenuItem onSelect={() => set({ dialog: { kind: 'export' } })}>Export all…</MenuItem>
              </MenuContent>
            </Menu>
          )}
          {!trash && (
            <Btn variant="primary" onClick={() => setEditing({ detail: null, kind: defaultKind[page] ?? 'login' })}>
              <Plus className="size-3.5" /> New
            </Btn>
          )}
          {trash && inPage.length > 0 && (
            <Btn variant="danger" onClick={() => run(() => remove(inPage.map((i) => i.id)))}>
              Empty Trash
            </Btn>
          )}
        </>
      }
    >
      <div className="flex h-full min-h-0 border-t border-border">
        <div className={cx('min-w-0 overflow-y-auto p-2', selected.length === 1 ? 'w-[300px] shrink-0 resize-x border-r border-border' : 'flex-1')}>
          {shown.length === 0 ? (
            <Empty icon={<KeyRound />} title={trash ? 'Trash is empty' : 'Nothing here yet'}>
              {!trash && 'Choose New to add a record.'}
            </Empty>
          ) : (
            <ul className={cx(grid && 'grid grid-cols-[repeat(auto-fill,minmax(170px,1fr))] gap-2')}>
              {shown.map((i, n) => (
                <li key={i.id} className="group relative">
                  <CtxMenu>
                    <CtxTrigger asChild>
                      <button
                        onClick={(e) => click(i.id, e)}
                        onContextMenu={() => !selected.includes(i.id) && setSelected([i.id])}
                        data-id={i.id}
                        tabIndex={selected.length ? (selected[0] === i.id ? 0 : -1) : n === 0 ? 0 : -1}
                        onKeyDown={(e) => {
                          arrow(e, i.id)
                          if (e.key === 'Delete') void run(() => remove(selected.length ? selected : [i.id]))
                        }}
                        aria-pressed={selected.includes(i.id)}
                        className={cx(
                          'flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left',
                          wide && 'pr-[76px]',
                          grid && 'flex-col !items-start border border-border bg-panel',
                          selected.includes(i.id) ? 'bg-accent-soft' : 'hover:bg-hover'
                        )}
                      >
                        <span className="flex size-7 shrink-0 items-center justify-center rounded-lg bg-hover text-[13px] font-semibold text-accent" aria-hidden="true">
                          {i.title.slice(0, 1).toUpperCase()}
                        </span>
                        <span className="min-w-0 flex-1 self-stretch">
                          <span className="flex items-center gap-1 text-[13px] font-medium">
                            <span className="truncate">{i.title}</span>
                            {i.favorite && <Star aria-label="Favorite" className="size-3 shrink-0 fill-current text-warn" />}
                          </span>
                          <span className="block truncate text-[11.5px] text-text-3">{i.subtitle || kindLabel(i.kind)}</span>
                        </span>
                        {wide && (
                          <>
                            <span className="hidden w-48 shrink-0 truncate text-[12px] text-text-3 md:block">{host(i.url)}</span>
                            <span className="hidden w-40 shrink-0 gap-1 overflow-hidden lg:flex">
                              {i.tags.slice(0, 2).map((t) => (
                                <span key={t} className="truncate rounded bg-hover px-1.5 py-0.5 text-[11px] text-text-2">
                                  {t}
                                </span>
                              ))}
                            </span>
                            <span className="hidden w-24 shrink-0 text-right text-[12px] text-text-3 sm:block">{date(i.modified)}</span>
                          </>
                        )}
                      </button>
                    </CtxTrigger>
                    {wide && !trash && (
                      <span className="absolute right-2 top-1/2 flex -translate-y-1/2 gap-0.5 opacity-0 focus-within:opacity-100 group-hover:opacity-100">
                        {i.subtitle && (
                          <IconBtn label={`Copy username of ${i.title}`} size="sm" onClick={() => copyMain(i.id, 'username')}>
                            <User className="size-3.5" />
                          </IconBtn>
                        )}
                        {i.password && (
                          <IconBtn label={`Copy password of ${i.title}`} size="sm" onClick={() => copyMain(i.id, 'password')}>
                            <KeyRound className="size-3.5" />
                          </IconBtn>
                        )}
                      </span>
                    )}
                    <CtxContent>{actions(selected.includes(i.id) ? selected : [i.id])}</CtxContent>
                  </CtxMenu>
                </li>
              ))}
            </ul>
          )}
        </div>
        {selected.length === 1 && (
          <div className="min-w-0 flex-1 overflow-y-auto p-5">
            <DetailPane
              key={selected[0]}
              id={selected[0]}
              onEdit={(detail) => setEditing({ detail, kind: detail.kind })}
              onClose={() => setSelected([])}
              onRemove={() => run(() => remove(selected))}
              onRestore={() => mutate(() => api.itemTrash(vault, selected, false))}
            />
          </div>
        )}
      </div>
      {editing && (
        <Editor
          detail={editing.detail}
          kind={editing.kind}
          onClose={(id) => {
            setEditing(null)
            if (id) setSelected([id])
          }}
        />
      )}
    </Page>
  )
}

function DetailPane({ id, onEdit, onClose, onRemove, onRestore }: { id: string; onEdit: (d: Detail) => void; onClose: () => void; onRemove: () => void; onRestore: () => void }) {
  const vault = useApp((s) => s.vault)!
  const modified = useApp((s) => s.items.find((i) => i.id === id)?.modified)
  const [d, setD] = useState<Detail | null>(null)
  const [shown, setShown] = useState<Record<string, string>>({})

  useEffect(() => {
    setShown({})
    // Gone from the list: deleted, or the vault just locked. Drop it rather than ask again.
    if (modified === undefined) return setD(null)
    void run(async () => setD(await api.itemDetail(vault, id)))
  }, [id, modified])
  // Revealed secrets are hidden again after 30 s and when the window loses focus.
  useEffect(() => {
    if (!Object.keys(shown).length) return
    const hide = () => setShown({})
    const t = setTimeout(hide, 30_000)
    window.addEventListener('blur', hide)
    return () => {
      clearTimeout(t)
      window.removeEventListener('blur', hide)
    }
  }, [shown])

  if (!d) return null

  const toggle = (key: string, load: (auth: Auth | null) => Promise<string>) =>
    run(async () => {
      if (key in shown) {
        const { [key]: _, ...rest } = shown
        return setShown(rest)
      }
      const value = await withAuth('Show secret', load)
      if (value !== undefined) setShown((s) => ({ ...s, [key]: value }))
    })
  const copy = (index: number, name: string) =>
    run(async () => {
      const seconds = await withAuth(`Copy ${name}`, (auth) => api.itemCopy(vault, d.id, index, auth))
      if (seconds !== undefined) copied(seconds, `${name} copied`)
    })

  return (
    <article className="mx-auto max-w-2xl">
      <header className="mb-4 flex items-start gap-3">
        <div className="min-w-0 flex-1">
          <h2 className="break-words text-[18px] font-semibold">{d.title}</h2>
          <p className="text-[12px] text-text-3">
            {kindLabel(d.kind)}
            {d.category && ` · ${d.category}`}
            {d.expires && ` · expires ${date(d.expires)}`}
          </p>
          {d.tags.length > 0 && (
            <p className="mt-1 flex flex-wrap gap-1">
              {d.tags.map((t) => (
                <span key={t} className="rounded-full bg-hover px-2 py-0.5 text-[11px]">
                  {t}
                </span>
              ))}
            </p>
          )}
        </div>
        {d.trashed ? (
          <Btn onClick={onRestore}>Restore</Btn>
        ) : (
          <>
            <IconBtn label="Favorite" active={d.favorite} onClick={() => mutate(() => api.itemBulk(vault, [d.id], { favorite: !d.favorite }))}>
              <Star className={cx('size-4', d.favorite && 'fill-current text-warn')} />
            </IconBtn>
            <Btn onClick={() => onEdit(d)}>
              <Pencil className="size-3.5" /> Edit
            </Btn>
          </>
        )}
        <IconBtn label={d.trashed ? 'Delete permanently' : 'Move to Trash'} onClick={onRemove}>
          <Trash2 className="size-4" />
        </IconBtn>
        <IconBtn label="Close record" onClick={onClose}>
          <X className="size-4" />
        </IconBtn>
      </header>

      <dl className="divide-y divide-border rounded-xl border border-border bg-panel">
        {d.fields.map((f, i) => {
          if (f.empty) return null
          const secret = f.kind === 'secret' || f.kind === 'secret-text' || f.kind === 'totp'
          const key = `f${i}`
          return (
            <div key={i} className="flex items-start gap-2 px-3.5 py-2">
              <div className="min-w-0 flex-1">
                <dt className="text-[11px] font-medium uppercase tracking-wide text-text-3">{f.name}</dt>
                {f.kind === 'totp' ? (
                  <dd>
                    <Totp item={d.id} field={i} />
                    {key in shown && <code className="select-text mt-1 block break-all text-[11px] text-text-3">{shown[key]}</code>}
                  </dd>
                ) : (
                  <dd className={cx('select-text whitespace-pre-wrap break-words text-[13px]', secret && 'font-mono')}>
                    {secret ? (shown[key] ?? '••••••••••') : f.value}
                  </dd>
                )}
              </div>
              {secret && (
                <IconBtn label={key in shown ? `Hide ${f.name}` : `Show ${f.name}`} size="sm" onClick={() => toggle(key, (auth) => api.itemReveal(vault, d.id, i, auth))}>
                  {key in shown ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
                </IconBtn>
              )}
              {f.kind === 'url' && (
                <IconBtn label="Open website" size="sm" onClick={() => run(() => api.openWebsite(vault, d.id))}>
                  <ExternalLink className="size-3.5" />
                </IconBtn>
              )}
              <IconBtn label={`Copy ${f.name}`} size="sm" onClick={() => copy(i, f.name)}>
                <Copy className="size-3.5" />
              </IconBtn>
            </div>
          )
        })}
      </dl>

      {d.notes && (
        <section className="mt-4">
          <h3 className="mb-1 text-[12px] font-semibold text-text-2">Notes</h3>
          <p className="select-text whitespace-pre-wrap break-words rounded-xl border border-border bg-panel px-3.5 py-2 text-[13px]">{d.notes}</p>
        </section>
      )}

      <section className="mt-4">
        <div className="mb-1 flex items-center justify-between">
          <h3 className="text-[12px] font-semibold text-text-2">Attachments</h3>
          {!d.trashed && (
            <Btn
              size="sm"
              variant="ghost"
              onClick={() =>
                run(async () => {
                  const p = await api.pick('files', 'Attach files')
                  if (p) await runOp('Attaching', (op) => api.itemAttach(vault, d.id, p.token, op))
                  setD(await api.itemDetail(vault, d.id))
                })
              }
            >
              <Paperclip className="size-3.5" /> Attach…
            </Btn>
          )}
        </div>
        <ul>
          {d.files.map((a) => (
            <li key={a.id} className="flex items-center gap-2 py-1 text-[13px]">
              <span className="min-w-0 flex-1 truncate">{a.name}</span>
              <span className="text-[11.5px] text-text-3">{bytes(a.size)}</span>
              <Btn
                size="sm"
                variant="ghost"
                onClick={() =>
                  run(async () => {
                    const p = await api.pick('save', 'Save a decrypted copy', undefined, a.name)
                    if (!p) return
                    const auth = await authIfAsked('Export attachment')
                    if (auth === undefined) return
                    await api.attachmentExport(vault, d.id, a.id, p.token, auth)
                    toast(`Saved to ${p.paths[0]}. That copy is not encrypted.`, 'success')
                  })
                }
              >
                Export…
              </Btn>
              <IconBtn
                label={`Remove ${a.name}`}
                size="sm"
                onClick={() =>
                  run(async () => {
                    if (!(await confirm('Remove attachment?', a.name, 'Remove', true))) return
                    await mutate(() => api.itemDetach(vault, d.id, a.id))
                    setD(await api.itemDetail(vault, d.id))
                  })
                }
              >
                <X className="size-3.5" />
              </IconBtn>
            </li>
          ))}
        </ul>
      </section>

      {d.history.length > 0 && (
        <details className="mt-4">
          <summary className="cursor-pointer text-[12px] font-semibold text-text-2">Previous values ({d.history.length})</summary>
          <ul className="mt-1">
            {d.history.map(([field, at], i) => (
              <li key={i} className="flex items-center gap-2 py-1 text-[12.5px]">
                <span className="w-40 shrink-0 text-text-3">
                  {field}, until {date(at)}
                </span>
                <code className="select-text min-w-0 flex-1 break-all">{shown[`h${i}`] ?? '••••••••'}</code>
                <IconBtn label="Show previous value" size="sm" onClick={() => toggle(`h${i}`, (auth) => api.itemRevealHistory(vault, d.id, i, auth))}>
                  <Eye className="size-3.5" />
                </IconBtn>
              </li>
            ))}
          </ul>
        </details>
      )}

      <p className="mt-4 text-[11.5px] text-text-3">
        Created {dateTime(d.created)} · modified {dateTime(d.modified)}
        {d.password_changed ? ` · password changed ${date(d.password_changed)}` : ''}
      </p>
    </article>
  )
}

/** The current one-time code with its countdown. */
function Totp({ item, field }: { item: string; field: number }) {
  const vault = useApp((s) => s.vault)!
  const [code, setCode] = useState<Code | null>(null)
  // A vault that asks for the password before showing a secret asks for each code.
  const [asks, setAsks] = useState(false)
  const load = () =>
    run(async () => {
      try {
        setCode(await api.itemOtp(vault, item, field, null))
      } catch (e) {
        if (!isCmdError(e) || e.code !== 'reauth') throw e
        setCode(null)
        setAsks(true)
      }
    })
  const show = () =>
    run(async () => {
      const shown = await withAuth('Show code', (auth) => api.itemOtp(vault, item, field, auth))
      if (shown) setCode(shown)
    })
  useEffect(() => {
    void load()
    const t = setInterval(() => {
      setCode((c) => {
        if (!c || c.remaining === null) return c
        if (c.remaining <= 1) {
          void load()
          return { ...c, remaining: 0 }
        }
        return { ...c, remaining: c.remaining - 1 }
      })
    }, 1000)
    return () => clearInterval(t)
  }, [item, field])
  if (!code)
    return asks ? (
      <Btn size="sm" onClick={show}>
        Show code
      </Btn>
    ) : null
  return (
    <span className="flex items-center gap-3">
      <span className="select-text font-mono text-[20px] tracking-widest">{code.code.replace(/(\d{3})(?=\d)/g, '$1 ')}</span>
      {code.remaining !== null ? (
        <span className={cx('text-[12px] tabular-nums', code.remaining < 6 ? 'text-warn' : 'text-text-3')}>{code.remaining}s</span>
      ) : (
        <Btn size="sm" onClick={() => run(async () => (await api.itemOtpNext(vault, item, field), await load()))}>
          Next code
        </Btn>
      )}
    </span>
  )
}

const FIELD_KINDS: { value: FieldKind; label: string }[] = [
  { value: 'text', label: 'Text' },
  { value: 'secret', label: 'Secret' },
  { value: 'secret-text', label: 'Secret, multi-line' },
  { value: 'multiline', label: 'Multi-line text' },
  { value: 'url', label: 'Web address' },
  { value: 'email', label: 'Email' },
  { value: 'totp', label: 'One-time code key' },
  { value: 'date', label: 'Date' },
]

/** `value: null` keeps what is stored, so secrets need not enter the window to edit a record. */
type Draft = { name: string; kind: FieldKind; value: string | null; previous?: string }

function Editor({ detail, kind: initialKind, onClose }: { detail: Detail | null; kind: ItemKind; onClose: (id?: string) => void }) {
  const vault = useApp((s) => s.vault)!
  const info = useApp((s) => s.info)!
  const templates = useApp((s) => s.templates)
  const fromKind = (k: ItemKind): Draft[] => info.kinds.find((x) => x.kind === k)!.template.map(([name, kind]) => ({ name, kind, value: '' }))

  const [kind, setKind] = useState<ItemKind>(initialKind)
  const [title, setTitle] = useState(detail?.title ?? '')
  const [fields, setFields] = useState<Draft[]>(
    detail ? detail.fields.map((f) => ({ name: f.name, kind: f.kind, value: f.value ?? (f.empty ? '' : null), previous: f.name })) : fromKind(initialKind)
  )
  const [notes, setNotes] = useState(detail?.notes ?? '')
  const [category, setCategory] = useState(detail?.category ?? '')
  const [tags, setTags] = useState(detail?.tags.join(', ') ?? '')
  const [expires, setExpires] = useState(detail?.expires ? new Date(detail.expires).toISOString().slice(0, 10) : '')
  const [rotate, setRotate] = useState(detail?.rotate_days ?? 0)
  const [generating, setGenerating] = useState<number | null>(null)
  const [busy, setBusy] = useState(false)

  const patch = (i: number, p: Partial<Draft>) => setFields(fields.map((f, j) => (j === i ? { ...f, ...p } : f)))
  const changeKind = (k: ItemKind) => {
    setKind(k)
    // Keep what has been typed.
    const typed = fields.filter((f) => f.value)
    setFields([...fromKind(k).map((f) => typed.find((t) => t.name === f.name) ?? f), ...typed.filter((t) => !fromKind(k).some((f) => f.name === t.name))])
  }

  // A new record gets a generated password, so adding one is: title, username, Ctrl+Enter.
  useEffect(() => {
    if (detail || get().info?.ui?.autofill === false) return
    if (!fields.some((f) => f.kind === 'secret' && /^password$/i.test(f.name) && f.value === '')) return
    let live = true
    void run(async () => {
      const [g] = await api.passwordGenerate(DEFAULTS.password, 1)
      if (live && g) setFields((fs) => fs.map((f) => (f.kind === 'secret' && /^password$/i.test(f.name) && f.value === '' ? { ...f, value: g.value } : f)))
    })
    return () => {
      live = false
    }
  }, [kind])

  const save = async (e: { preventDefault(): void }) => {
    e.preventDefault()
    if (busy || !title.trim()) return
    setBusy(true)
    const input: ItemInput = {
      id: detail?.id ?? null,
      kind,
      title,
      fields,
      notes,
      category,
      tags: tags.split(',').map((t) => t.trim()).filter(Boolean),
      favorite: detail?.favorite ?? false,
      expires: expires ? new Date(`${expires}T00:00:00`).getTime() : null,
      rotate_days: rotate,
    }
    const id = await mutate(() => api.itemSave(vault, input))
    if (id) onClose(id)
    else setBusy(false)
  }

  const reveal = (i: number) =>
    run(async () => {
      const stored = detail!.fields.findIndex((f) => f.name === fields[i].previous)
      const value = await withAuth('Edit secret', (auth) => api.itemReveal(vault, detail!.id, stored, auth))
      if (value !== undefined) patch(i, { value })
    })

  return (
    <Modal open onOpenChange={(o) => !o && onClose()} title={detail ? `Edit ${detail.title}` : 'New record'} width={600}>
      <form
        onSubmit={save}
        onKeyDown={(e) => (e.ctrlKey || e.metaKey) && e.key === 'Enter' && void save(e)}
        className="space-y-3 pb-2"
        autoComplete="off"
      >
        <div className="grid grid-cols-[1fr_180px] gap-2">
          <Field label="Title">
            <input aria-label="Title" className={inputCls} autoFocus={!detail} value={title} onChange={(e) => setTitle(e.target.value)} />
          </Field>
          <Field label="Type">
            <select
              aria-label="Type"
              className={inputCls}
              value={kind}
              onChange={(e) => {
                const template = templates.find((t) => t.id === e.target.value)
                if (template) {
                  setKind('custom')
                  setCategory(template.category)
                  setFields(template.fields.map(([name, kind]) => ({ name, kind, value: '' })))
                } else changeKind(e.target.value as ItemKind)
              }}
            >
              {info.kinds.map((k) => (
                <option key={k.kind} value={k.kind}>
                  {k.label}
                </option>
              ))}
              {!detail && templates.length > 0 && (
                <optgroup label="Your templates">
                  {templates.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name}
                    </option>
                  ))}
                </optgroup>
              )}
            </select>
          </Field>
        </div>

        {fields.map((f, i) => (
          <div key={i}>
            <div className="mb-1 flex items-center gap-1">
              <input aria-label="Field name" className="min-w-0 flex-1 bg-transparent text-[12px] font-medium text-text-2 outline-none focus:underline" value={f.name} onChange={(e) => patch(i, { name: e.target.value })} />
              <select aria-label={`Type of ${f.name}`} className="rounded bg-transparent text-[11px] text-text-3" value={f.kind} onChange={(e) => patch(i, { kind: e.target.value as FieldKind })}>
                {FIELD_KINDS.map((k) => (
                  <option key={k.value} value={k.value}>
                    {k.label}
                  </option>
                ))}
              </select>
              <IconBtn label={`Remove field ${f.name}`} size="sm" onClick={() => setFields(fields.filter((_, j) => j !== i))}>
                <X className="size-3" />
              </IconBtn>
            </div>
            {f.value === null ? (
              <div className="flex items-center gap-2">
                <span className="flex-1 font-mono text-text-3">••••••••••</span>
                <Btn size="sm" onClick={() => reveal(i)}>
                  Show and edit
                </Btn>
                <Btn size="sm" variant="ghost" onClick={() => patch(i, { value: '' })}>
                  Replace
                </Btn>
              </div>
            ) : f.kind === 'secret' || f.kind === 'totp' ? (
              <div className="flex items-start gap-1">
                <div className="flex-1">
                  <PasswordInput label={f.name} value={f.value} onChange={(value) => patch(i, { value })} />
                  {f.kind === 'secret' && /password|passphrase/i.test(f.name) && <StrengthMeter password={f.value} />}
                </div>
                {f.kind === 'secret' ? (
                  <>
                    <IconBtn
                      label="Generate a new password"
                      onClick={() =>
                        run(async () => {
                          const [g] = await api.passwordGenerate(DEFAULTS.password, 1)
                          if (g) patch(i, { value: g.value })
                        })
                      }
                    >
                      <RefreshCw className="size-4" />
                    </IconBtn>
                    <IconBtn label="Generator options" onClick={() => setGenerating(generating === i ? null : i)}>
                      <KeyRound className="size-4" />
                    </IconBtn>
                  </>
                ) : (
                  <IconBtn
                    label="Read from a QR code image"
                    onClick={() =>
                      run(async () => {
                        const p = await api.pick('open', 'Choose a QR code image', 'image')
                        if (p) patch(i, { value: await api.qrRead(p.token) })
                      })
                    }
                  >
                    <QrCode className="size-4" />
                  </IconBtn>
                )}
              </div>
            ) : f.kind === 'multiline' || f.kind === 'secret-text' ? (
              <textarea aria-label={f.name} className={cx(inputCls, '!h-20 py-1.5 font-mono')} spellCheck={false} value={f.value} onChange={(e) => patch(i, { value: e.target.value })} />
            ) : (
              <input aria-label={f.name} className={inputCls} type={f.kind === 'date' ? 'date' : 'text'} spellCheck={false} value={f.value} onChange={(e) => patch(i, { value: e.target.value })} />
            )}
            {f.kind === 'totp' && <p className="mt-1 text-[11.5px] text-text-3">Keeping codes next to the password means one unlocked vault gives both factors. A separate device is safer.</p>}
            {generating === i && (
              <div className="mt-2 rounded-lg border border-border bg-panel-2 p-3">
                <GeneratorBody
                  onUse={(value) => {
                    patch(i, { value })
                    setGenerating(null)
                  }}
                />
              </div>
            )}
          </div>
        ))}
        <div className="flex gap-2">
          <Btn size="sm" variant="ghost" onClick={() => setFields([...fields, { name: `Field ${fields.length + 1}`, kind: 'text', value: '' }])}>
            <Plus className="size-3.5" /> Add field
          </Btn>
          <Btn
            size="sm"
            variant="ghost"
            onClick={() =>
              run(async () => {
                const name = await askText('Save as template', 'Template name', title)
                if (name) await mutate(() => api.templateSave(vault, name, category, fields.map((f) => [f.name, f.kind])))
              })
            }
          >
            Save layout as template…
          </Btn>
        </div>

        <Field label="Notes">
          <textarea aria-label="Notes" className={cx(inputCls, '!h-20 py-1.5')} value={notes} onChange={(e) => setNotes(e.target.value)} />
        </Field>
        <div className="grid grid-cols-2 gap-2">
          <Field label="Tags (comma separated)">
            <input aria-label="Tags" className={inputCls} value={tags} onChange={(e) => setTags(e.target.value)} />
          </Field>
          <Field label="Category">
            <input aria-label="Category" className={inputCls} value={category} onChange={(e) => setCategory(e.target.value)} />
          </Field>
          <Field label="Expires">
            <input aria-label="Expires" type="date" className={inputCls} value={expires} onChange={(e) => setExpires(e.target.value)} />
          </Field>
          <Field label="Remind to change every (days, 0 = never)">
            <input aria-label="Rotation reminder in days" type="number" min={0} className={inputCls} value={rotate} onChange={(e) => setRotate(Math.max(0, Number(e.target.value) || 0))} />
          </Field>
        </div>
        <div className="flex justify-end gap-2">
          <Btn variant="ghost" onClick={() => onClose()}>
            Cancel
          </Btn>
          <Btn type="submit" variant="primary" disabled={busy || !title.trim()}>
            Save
          </Btn>
        </div>
      </form>
    </Modal>
  )
}

