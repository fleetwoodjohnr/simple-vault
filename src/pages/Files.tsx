// Encrypted files. "Files" lists every file; "Folders" browses the tree.

import { useEffect, useMemo, useState } from 'react'
import {
  ChevronRight, Copy, Download, ExternalLink, File, FilePlus2, Folder, FolderInput, FolderPlus, History, PackagePlus, Pencil, Star, Tags, Trash2, Undo2,
  HardDrive, Upload,
} from 'lucide-react'
import { api } from '../lib/ipc'
import { bytes, date, dateTime } from '../lib/format'
import type { DriveStatus, NodeInfo, Picked, VersionInfo } from '../lib/types'
import { Btn, CtxContent, CtxItem, CtxMenu, CtxSep, CtxTrigger, IconBtn, Modal, cx, inputCls } from '../ui'
import { Empty, Page } from '../app/shared'
import { askText, authIfAsked, choose, confirm, get, mutate, run, runOp, set, toast, useApp, withAuth } from '../app/store'
import { Preview, canPreview } from '../shared/Preview'

type Sort = 'name' | 'size' | 'modified'

/** "a/b/c" of the folders above a node. */
export function pathOf(nodes: NodeInfo[], id: string | null): NodeInfo[] {
  const out: NodeInfo[] = []
  for (let n = nodes.find((x) => x.id === id); n && out.length < 100; n = nodes.find((x) => x.id === n!.parent)) out.unshift(n)
  return out
}

export async function importInto(picked: Picked, parent: string | null) {
  const vault = get().vault!
  let onConflict: 'keep-both' | 'new-version' | 'skip' = 'keep-both'
  if (get().nodes.some((n) => !n.trashed && n.parent === parent && picked.names.includes(n.name))) {
    const answer = await choose('Some names already exist here', [
      { value: 'new-version', label: 'Add as new versions' },
      { value: 'keep-both', label: 'Keep both' },
      { value: 'skip', label: 'Skip those' },
    ])
    if (!answer) return
    onConflict = answer as typeof onConflict
  }
  const report = await runOp('Encrypting', (op) => api.filesImport(vault, picked.token, parent, onConflict, op))
  if (!report) return
  toast(`Added ${report.files} file(s) (${bytes(report.bytes)}). The originals are unchanged.`, 'success')
  if (report.files) set({ originals: picked })
  if (report.skipped.length) toast(`Skipped ${report.skipped.length}: ${report.skipped.slice(0, 3).map(([n, why]) => `${n} (${why})`).join('; ')}`, 'error')
}

async function pickAndImport(kind: 'files' | 'folder', parent: string | null) {
  const picked = await api.pick(kind, kind === 'files' ? 'Add files to the vault' : 'Add a folder to the vault')
  if (picked) await importInto(picked, parent)
}

async function removeOriginals(picked: Picked) {
  const ok = await confirm(
    'Delete the originals?',
    `Deletes ${picked.paths.length === 1 ? picked.paths[0] : `the ${picked.paths.length} items you added`}. Only files whose exact contents are in the vault are deleted; anything else stays. This is not secure erasure: SSDs, snapshotting filesystems and synced folders can keep old copies. Deleted files do not go to the recycle bin.`,
    'Delete originals',
    true
  )
  if (!ok) return
  const report = await runOp('Removing originals', (op) => api.filesRemoveOriginals(get().vault!, picked.token, op))
  if (!report) return
  set({ originals: null })
  toast(`Deleted ${report.removed} original file(s).`, 'success')
  if (report.kept.length) toast(`Kept ${report.kept.length}: ${report.kept.slice(0, 3).map(([n, why]) => `${n} (${why})`).join('; ')}`, 'error')
}

export function Files({ tree }: { tree: boolean }) {
  const nodes = useApp((s) => s.nodes)
  const vault = useApp((s) => s.vault)!
  const dropped = useApp((s) => s.dropped)
  const originals = useApp((s) => s.originals)
  const focus = useApp((s) => s.focus)
  const [folder, setFolder] = useState<string | null>(null)
  const [selected, setSelected] = useState<string[]>([])
  const [filter, setFilter] = useState('')
  const [sort, setSort] = useState<Sort>('name')
  const [preview, setPreview] = useState<{ name: string; data: Promise<ArrayBuffer> } | null>(null)
  const [versions, setVersions] = useState<NodeInfo | null>(null)

  const live = useMemo(() => nodes.filter((n) => !n.trashed), [nodes])
  const current = tree ? (live.some((n) => n.id === folder) ? folder : null) : null
  const shown = useMemo(() => {
    const q = filter.toLowerCase()
    return live
      .filter((n) => (q ? [n.name, n.description, ...n.tags].some((s) => s.toLowerCase().includes(q)) : tree ? n.parent === current : !n.dir))
      .sort((a, b) => Number(b.dir) - Number(a.dir) || (sort === 'size' ? b.size - a.size : sort === 'modified' ? b.modified - a.modified : a.name.localeCompare(b.name)))
  }, [live, filter, sort, tree, current])
  const trashed = nodes.filter((n) => n.trashed && !nodes.some((p) => p.id === n.parent && p.trashed))

  useEffect(() => {
    if (!dropped) return
    set({ dropped: null })
    void importInto(dropped, current)
  }, [dropped?.token])
  useEffect(() => {
    const target = nodes.find((n) => n.id === focus)
    if (!target) return
    setFolder(target.parent)
    setSelected([target.id])
    set({ focus: null })
  }, [focus])
  useEffect(() => setSelected([]), [current, tree])

  const [drive, setDrive] = useState<DriveStatus | null>(null)
  const checkDrive = async () => setDrive(await api.driveGet(vault))
  useEffect(() => void run(checkDrive), [vault, nodes])
  const openDrive = async () => {
    const ok = await confirm(
      'Open these files as a drive?',
      'Until you close the drive or lock the vault, every program you run can read the files. The system and other programs may keep copies, such as thumbnails and recent-file lists, which stay after it closes.',
      'Continue'
    )
    if (!ok) return
    const mode = await choose('How should the drive open?', [
      { value: 'read', label: 'Read-only' },
      { value: 'write', label: 'Allow saving: programs can change and delete files' },
    ])
    if (!mode) return
    await withAuth('Open the drive', (auth) => api.driveOpen(vault, mode === 'write', auth))
    await checkDrive()
  }

  const open = async (n: NodeInfo) => {
    if (n.dir) {
      if (!tree) return
      setFilter('')
      setFolder(n.id)
    } else if (canPreview(n.name)) {
      const auth = await authIfAsked('Preview file')
      if (auth !== undefined) setPreview({ name: n.name, data: api.filePreview(vault, n.id, auth) })
    } else toast('No preview for this file type. Export it to open it with another program.')
  }

  const exportNodes = async (ids: string[]) => {
    const ok = await confirm('Export unencrypted copies?', 'Exported files are readable by any program until you delete them. The vault keeps its encrypted copy.', 'Choose folder')
    if (!ok) return
    const dest = await api.pick('folder', 'Export into')
    if (!dest) return
    const auth = await authIfAsked('Export files')
    if (auth === undefined) return
    const n = await runOp('Decrypting', (op) => api.filesExport(vault, ids, dest.token, op, auth))
    if (n !== undefined) toast(`Exported ${n} file(s) to ${dest.paths[0]}`, 'success')
  }
  const move = async (ids: string[]) => {
    const targets = live.filter((n) => n.dir && !ids.includes(n.id))
    const to = await choose('Move to', [{ value: '', label: 'Top of vault' }, ...targets.map((n) => ({ value: n.id, label: pathOf(live, n.id).map((p) => p.name).join(' / ') }))])
    if (to !== null) await mutate(() => api.nodeMove(vault, ids, to || null))
  }
  const rename = async (n: NodeInfo) => {
    const name = await askText('Rename', 'Name', n.name)
    if (name && name !== n.name) await mutate(() => api.nodeRename(vault, n.id, name))
  }
  const describe = async (n: NodeInfo) => {
    const description = await askText('Description', 'Description', n.description || ' ')
    if (description !== null) await mutate(() => api.nodeDetails(vault, n.id, description.trim(), n.tags, n.favorite))
  }
  const tag = async (n: NodeInfo) => {
    const value = await askText('Tags', 'Comma separated', n.tags.join(', ') || ' ')
    if (value !== null) await mutate(() => api.nodeDetails(vault, n.id, n.description, value.split(',').map((t) => t.trim()).filter(Boolean), n.favorite))
  }
  const transfer = async (ids: string[], moving: boolean) => {
    const others = get().info!.vaults.filter((v) => v.unlocked && v.id !== vault)
    if (!others.length) return toast('Unlock the destination vault first')
    const to = await choose(moving ? 'Move to vault' : 'Copy to vault', others.map((v) => ({ value: v.id, label: v.name })))
    if (!to) return
    const auth = await authIfAsked(moving ? 'Move files' : 'Copy files')
    if (auth === undefined) return
    await runOp(moving ? 'Moving' : 'Copying', (op) => api.transfer(vault, to, [], ids, moving, op, auth))
  }
  const trash = (ids: string[]) => mutate(() => api.nodeTrash(vault, ids, true))
  const packageThese = (ids: string[]) => set({ page: 'encrypt', request: `vault:${ids.join(',')}` })
  const findDuplicates = async () => {
    const groups = await api.filesDuplicates(vault)
    if (!groups.length) return toast('No duplicate files', 'success')
    const extra = groups.flatMap((g) => g.slice(1))
    const names = groups.slice(0, 5).map((g) => nodes.find((n) => n.id === g[0])?.name).join(', ')
    if (await confirm('Duplicate files', `${groups.length} file(s) are stored more than once, for example ${names}. Move the ${extra.length} extra copies to Trash, keeping one of each?`, 'Move to Trash'))
      await trash(extra)
  }

  const crumbs = tree ? pathOf(live, current) : []
  const chosen = (n: NodeInfo) => (selected.includes(n.id) ? selected : [n.id])

  return (
    <Page
      flush
      title={tree ? 'Folders' : 'Files'}
      subtitle={`${shown.length} item${shown.length === 1 ? '' : 's'}${selected.length ? ` · ${selected.length} selected` : ''}`}
      actions={
        <>
          {originals && (
            <Btn variant="ghost" onClick={() => run(() => removeOriginals(originals))}>
              Delete originals…
            </Btn>
          )}
          <input aria-label="Filter files" className={cx(inputCls, '!w-44')} placeholder="Filter" value={filter} onChange={(e) => setFilter(e.target.value)} />
          <select aria-label="Sort" className={cx(inputCls, '!w-auto')} value={sort} onChange={(e) => setSort(e.target.value as Sort)}>
            <option value="name">By name</option>
            <option value="size">By size</option>
            <option value="modified">By date</option>
          </select>
          {selected.length > 0 && (
            <>
              <Btn onClick={() => run(() => exportNodes(selected))}>
                <Download className="size-3.5" /> Export
              </Btn>
              <Btn onClick={() => packageThese(selected)}>
                <PackagePlus className="size-3.5" /> Package
              </Btn>
              <IconBtn label="Move to Trash" onClick={() => trash(selected)}>
                <Trash2 className="size-4" />
              </IconBtn>
            </>
          )}
          {tree && (
            <IconBtn
              label="New folder"
              onClick={() =>
                run(async () => {
                  const name = await askText('New folder', 'Name')
                  if (name) await mutate(() => api.folderNew(vault, current, name))
                })
              }
            >
              <FolderPlus className="size-4" />
            </IconBtn>
          )}
          {!tree && (
            <IconBtn label="Find duplicates" onClick={() => run(findDuplicates)}>
              <Copy className="size-4" />
            </IconBtn>
          )}
          {drive?.available && !drive.path && (
            <IconBtn label="Open as a drive" onClick={() => run(openDrive)}>
              <HardDrive className="size-4" />
            </IconBtn>
          )}
          <IconBtn label="Add a folder" onClick={() => run(() => pickAndImport('folder', current))}>
            <Upload className="size-4" />
          </IconBtn>
          <Btn variant="primary" onClick={() => run(() => pickAndImport('files', current))}>
            <FilePlus2 className="size-3.5" /> Add files
          </Btn>
        </>
      }
    >
      <div className="flex h-full min-h-0 flex-col border-t border-border">
        {drive?.path && (
          <div role="status" className="flex flex-wrap items-center gap-2 border-b border-border bg-accent-soft px-4 py-2 text-[12.5px]">
            <span className="min-w-0 flex-1">
              Open as a drive at <code className="break-all">{drive.path}</code>
            </span>
            <Btn onClick={() => run(() => api.driveShow(vault))}>Show</Btn>
            <Btn
              onClick={() =>
                run(async () => {
                  await api.driveClose(vault)
                  await checkDrive()
                })
              }
            >
              Close drive
            </Btn>
          </div>
        )}
        {tree && (
          <nav aria-label="Folder" className="flex flex-wrap items-center gap-1 px-4 py-2 text-[12.5px]">
            <button className="rounded px-1 hover:bg-hover" onClick={() => setFolder(null)}>
              Vault
            </button>
            {crumbs.map((c) => (
              <span key={c.id} className="flex items-center gap-1">
                <ChevronRight className="size-3 text-text-3" />
                <button className="rounded px-1 hover:bg-hover" onClick={() => setFolder(c.id)}>
                  {c.name}
                </button>
              </span>
            ))}
          </nav>
        )}
        <div className="min-h-0 flex-1 overflow-y-auto px-2 pb-4">
          {shown.length === 0 && (
            <Empty icon={<File />} title={filter ? 'No matches' : 'No files here'}>
              {!filter && 'Drop files or folders on the window, or choose Add files.'}
            </Empty>
          )}
          <ul>
            {shown.map((n) => (
              <li key={n.id}>
                <CtxMenu>
                  <CtxTrigger asChild>
                    <div
                      draggable={tree}
                      onDragStart={(e) => e.dataTransfer.setData('text/x-node', JSON.stringify(chosen(n)))}
                      onDragOver={(e) => n.dir && e.preventDefault()}
                      onDrop={(e) => {
                        const ids: string[] = JSON.parse(e.dataTransfer.getData('text/x-node') || '[]')
                        if (n.dir && ids.length && !ids.includes(n.id)) void mutate(() => api.nodeMove(vault, ids, n.id))
                      }}
                      onContextMenu={() => !selected.includes(n.id) && setSelected([n.id])}
                      className={cx('flex items-center gap-2.5 rounded-lg px-2 py-1.5', selected.includes(n.id) ? 'bg-accent-soft' : 'hover:bg-hover')}
                    >
                      <input
                        type="checkbox"
                        aria-label={`Select ${n.name}`}
                        checked={selected.includes(n.id)}
                        onChange={() => setSelected(selected.includes(n.id) ? selected.filter((x) => x !== n.id) : [...selected, n.id])}
                      />
                      {n.dir ? <Folder className="size-4 shrink-0 text-accent" /> : <File className="size-4 shrink-0 text-text-3" />}
                      <button className="min-w-0 flex-1 text-left" onClick={() => open(n)}>
                        <span className="block truncate text-[13px]">
                          {n.name} {n.favorite && <Star aria-label="Favorite" className="inline size-3 fill-current text-warn" />}
                        </span>
                        {(n.description || n.tags.length > 0 || (!tree && n.parent)) && (
                          <span className="block truncate text-[11.5px] text-text-3">
                            {[!tree && n.parent ? pathOf(live, n.parent).map((p) => p.name).join('/') : '', n.description, n.tags.map((t) => `#${t}`).join(' ')].filter(Boolean).join(' · ')}
                          </span>
                        )}
                      </button>
                      <span className="w-20 text-right text-[11.5px] text-text-3">{n.dir ? '' : bytes(n.size)}</span>
                      <span className="hidden w-24 text-right text-[11.5px] text-text-3 md:block">{date(n.modified)}</span>
                    </div>
                  </CtxTrigger>
                  <CtxContent>
                    <CtxItem icon={<ExternalLink className="size-3.5" />} onSelect={() => open(n)}>
                      {n.dir ? 'Open' : 'Preview'}
                    </CtxItem>
                    <CtxItem icon={<Download className="size-3.5" />} onSelect={() => run(() => exportNodes(chosen(n)))}>
                      Export…
                    </CtxItem>
                    <CtxItem icon={<PackagePlus className="size-3.5" />} onSelect={() => packageThese(chosen(n))}>
                      Create encrypted package…
                    </CtxItem>
                    <CtxSep />
                    <CtxItem icon={<Pencil className="size-3.5" />} onSelect={() => run(() => rename(n))}>
                      Rename…
                    </CtxItem>
                    <CtxItem onSelect={() => run(() => describe(n))}>Description…</CtxItem>
                    <CtxItem icon={<Tags className="size-3.5" />} onSelect={() => run(() => tag(n))}>
                      Tags…
                    </CtxItem>
                    <CtxItem icon={<Star className="size-3.5" />} onSelect={() => mutate(() => api.nodeDetails(vault, n.id, n.description, n.tags, !n.favorite))}>
                      Toggle favorite
                    </CtxItem>
                    <CtxItem icon={<FolderInput className="size-3.5" />} onSelect={() => run(() => move(chosen(n)))}>
                      Move to…
                    </CtxItem>
                    <CtxItem icon={<Copy className="size-3.5" />} onSelect={() => runOp('Duplicating', (op) => api.nodeDuplicate(vault, chosen(n), n.parent, op))}>
                      Duplicate
                    </CtxItem>
                    <CtxItem onSelect={() => run(() => transfer(chosen(n), false))}>Copy to another vault…</CtxItem>
                    <CtxItem onSelect={() => run(() => transfer(chosen(n), true))}>Move to another vault…</CtxItem>
                    {!n.dir && (
                      <CtxItem icon={<History className="size-3.5" />} onSelect={() => setVersions(n)}>
                        Version history…
                      </CtxItem>
                    )}
                    <CtxSep />
                    <CtxItem icon={<Trash2 className="size-3.5" />} onSelect={() => trash(chosen(n))}>
                      Move to Trash
                    </CtxItem>
                  </CtxContent>
                </CtxMenu>
              </li>
            ))}
          </ul>
          {trashed.length > 0 && !tree && (
            <details className="mt-4 px-2">
              <summary className="cursor-pointer text-[12px] font-semibold text-text-2">Trashed files ({trashed.length})</summary>
              <ul>
                {trashed.map((n) => (
                  <li key={n.id} className="flex items-center gap-2 py-1 text-[13px]">
                    <span className="min-w-0 flex-1 truncate">{n.name}</span>
                    <IconBtn label={`Restore ${n.name}`} size="sm" onClick={() => mutate(() => api.nodeTrash(vault, [n.id], false))}>
                      <Undo2 className="size-3.5" />
                    </IconBtn>
                    <IconBtn
                      label={`Delete ${n.name} permanently`}
                      size="sm"
                      onClick={() =>
                        run(async () => {
                          if (await confirm('Delete permanently?', `${n.name} cannot be recovered afterwards, except from a backup.`, 'Delete', true)) await mutate(() => api.nodePurge(vault, [n.id]))
                        })
                      }
                    >
                      <Trash2 className="size-3.5" />
                    </IconBtn>
                  </li>
                ))}
              </ul>
            </details>
          )}
        </div>
      </div>
      <Modal open={!!preview} onOpenChange={(o) => !o && setPreview(null)} title={preview?.name ?? ''} width={760}>
        {preview && <Preview name={preview.name} load={() => preview.data} />}
      </Modal>
      {versions && <Versions node={versions} onClose={() => setVersions(null)} />}
    </Page>
  )
}

function Versions({ node, onClose }: { node: NodeInfo; onClose: () => void }) {
  const vault = useApp((s) => s.vault)!
  const [list, setList] = useState<VersionInfo[]>([])
  const load = () => run(async () => setList(await api.fileVersions(vault, node.id)))
  useEffect(() => void load(), [node.id])
  return (
    <Modal open onOpenChange={onClose} title={`Versions of ${node.name}`} description="Add a file with the same name to this folder and choose “new version”.">
      <ul>
        {list.map((v) => (
          <li key={v.index} className="flex items-center gap-2 py-1.5 text-[13px]">
            <span className="flex-1">
              {dateTime(v.added)} · {bytes(v.size)} {v.current && <span className="text-text-3">(current)</span>}
            </span>
            {!v.current && (
              <>
                <Btn size="sm" onClick={() => mutate(() => api.versionRestore(vault, node.id, v.index)).then(load)}>
                  Make current
                </Btn>
                <IconBtn
                  label="Delete this version"
                  size="sm"
                  onClick={() =>
                    run(async () => {
                      if (!(await confirm('Delete this version?', 'It cannot be recovered afterwards, except from a backup.', 'Delete', true))) return
                      await mutate(() => api.versionDelete(vault, node.id, v.index))
                      await load()
                    })
                  }
                >
                  <Trash2 className="size-3.5" />
                </IconBtn>
              </>
            )}
          </li>
        ))}
      </ul>
    </Modal>
  )
}
