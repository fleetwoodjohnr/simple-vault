import { useEffect } from 'react'
import { listen } from '@tauri-apps/api/event'
import { api } from '../lib/ipc'
import { TooltipProvider } from '../ui'
import { configure, define, handleKeydown, runCommand } from './commands'
import { Dialogs } from './Dialogs'
import { PAGES, defaultKind } from './pages'
import { Shell } from './Shell'
import { checkForUpdates, get, go, isOpen, lockAll, refresh, run, set, setUi, startEvents, toast, ui, useApp } from './store'
import { applyScale, applyTheme, startTheme } from './theme'
import { Welcome } from './Unlock'
import { topicFor } from './Help'
import { PackageView } from '../shared/PackageView'

function registerCommands() {
  define({ id: 'lock', label: 'Lock all vaults', keys: 'Mod-l', global: true, run: lockAll })
  define({ id: 'search', label: 'Search and commands', keys: 'Mod-k', global: true, run: () => set({ dialog: { kind: 'palette' } }) })
  define({ id: 'generate', label: 'Generate a password', keys: 'Mod-g', run: () => set({ dialog: { kind: 'generator' } }) })
  define({
    id: 'new',
    label: 'New record',
    keys: 'Mod-n',
    needsOpen: true,
    run: () => {
      if (!(get().page in defaultKind) && !['all', 'passwords', 'favorites'].includes(get().page)) go('all')
      set({ request: 'new' })
    },
  })
  define({ id: 'new-vault', label: 'New vault', run: () => set({ dialog: { kind: 'new-vault' } }) })
  define({ id: 'package', label: 'Create an encrypted package', keys: 'Mod-Shift-e', run: () => go('encrypt') })
  define({
    id: 'open-package',
    label: 'Open an encrypted package',
    keys: 'Mod-o',
    run: () => run(async () => set({ pkg: await api.pick('open', 'Open a package', 'package') })),
  })
  define({ id: 'import', label: 'Import passwords from another app', needsOpen: true, run: () => set({ dialog: { kind: 'import' } }) })
  define({ id: 'export', label: 'Export records', needsOpen: true, run: () => set({ dialog: { kind: 'export' } }) })
  define({ id: 'help', label: 'Help', keys: 'F1', global: true, run: () => set({ dialog: { kind: 'help', topic: topicFor(get().page) } }) })
  define({ id: 'restore', label: 'Restore a backup', run: () => set({ dialog: { kind: 'restore' } }) })
  define({ id: 'sidebar', label: 'Show or hide the sidebar', keys: 'Mod-b', global: true, run: () => setUi({ nav: { hidden: [], ...ui().nav, collapsed: !ui().nav?.collapsed } }) })
  define({ id: 'privacy', label: 'Privacy mode (blur contents)', keys: 'Mod-Shift-p', global: true, run: () => setUi({ privacy: !ui().privacy }) })
  define({ id: 'theme', label: 'Switch light or dark', run: () => applyTheme(get().dark ? 'light' : 'dark') })
  define({ id: 'shortcuts', label: 'Keyboard shortcuts', keys: 'Mod-/', run: () => set({ dialog: { kind: 'shortcuts' } }) })
  PAGES.forEach((p, i) => define({ id: `page:${p.id}`, label: `Go to ${p.label}`, keys: i < 9 ? `Alt-${i + 1}` : undefined, run: () => go(p.id) }))
}

export function App() {
  const info = useApp((s) => s.info)
  const pkg = useApp((s) => s.pkg)

  useEffect(() => {
    startTheme()
    registerCommands()
    configure(undefined, isOpen)
    void run(async () => {
      await refresh()
      await startEvents()
      await listen<string>('command', ({ payload }) => void runCommand(payload))
    })

    // Tell the backend the person is here, at most every 10 s.
    let last = 0
    const activity = () => {
      if (Date.now() - last < 10_000) return
      last = Date.now()
      void api.activity()
    }
    const events = ['keydown', 'pointerdown', 'pointermove', 'wheel'] as const
    events.forEach((e) => window.addEventListener(e, activity, { passive: true }))
    window.addEventListener('keydown', handleKeydown, true)
    // The webview's own menu offers "Reload" and "Inspect"; ours replace it.
    const noMenu = (e: MouseEvent) => !(e.target as HTMLElement).closest('input, textarea, .select-text') && e.preventDefault()
    window.addEventListener('contextmenu', noMenu)

    const backups = setInterval(() => {
      void run(async () => {
        for (const r of await api.backupRunDue()) toast(r.error ? `Backup of ${r.vault} failed: ${r.error}` : `Backed up ${r.vault}`, r.error ? 'error' : 'success')
      })
    }, 60_000)
    // The backend decides whether a check is due.
    const updates = () => void checkForUpdates(true)
    const first = setTimeout(updates, 5_000)
    const hourly = setInterval(updates, 3_600_000)
    return () => {
      clearTimeout(first)
      clearInterval(hourly)
      events.forEach((e) => window.removeEventListener(e, activity))
      window.removeEventListener('keydown', handleKeydown, true)
      window.removeEventListener('contextmenu', noMenu)
      clearInterval(backups)
    }
  }, [])

  useEffect(() => {
    configure(info?.ui?.shortcuts, isOpen)
    applyScale(info?.ui?.scale)
  }, [info?.ui])

  if (!info) return null
  return (
    <TooltipProvider>
      {info.vaults.length > 0 ? (
        <Shell />
      ) : pkg ? (
        <div className="h-screen">
          <PackageView key={pkg.token} picked={pkg} onClose={() => set({ pkg: null })} />
        </div>
      ) : (
        <Welcome />
      )}
      <Dialogs />
    </TooltipProvider>
  )
}
