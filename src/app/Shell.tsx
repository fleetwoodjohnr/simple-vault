import { useEffect, useState } from 'react'
import { ChevronsUpDown, Lock, LockOpen, Monitor, Moon, Palette, PanelLeft, Plus, Search, Sun } from 'lucide-react'
import { api } from '../lib/ipc'
import { ACCENTS } from './accents'
import { applyAccent, applyTheme, type ThemePref } from './theme'
import { IconBtn, Menu, MenuContent, MenuItem, MenuSep, MenuTrigger, Tip, cx } from '../ui'
import { Dashboard } from '../pages/Dashboard'
import { Encrypt } from '../pages/Encrypt'
import { Files } from '../pages/Files'
import { Items } from '../pages/Items'
import { Security } from '../pages/Security'
import { SettingsPage } from '../pages/Settings'
import { Vaults } from '../pages/Vaults'
import { PackageView } from '../shared/PackageView'
import { runCommand } from './commands'
import { Logo } from './Logo'
import { PAGES } from './pages'
import { currentVault, go, mutate, run, selectVault, set, useApp, type Page } from './store'
import { Unlock } from './Unlock'

const THEMES: { id: ThemePref; label: string; icon: typeof Sun }[] = [
  { id: 'light', label: 'Light', icon: Sun },
  { id: 'dark', label: 'Dark', icon: Moon },
  { id: 'system', label: 'System', icon: Monitor },
]

/** Pages that work without an unlocked vault. */
const OPEN_PAGES: Page[] = ['vaults', 'encrypt', 'settings']

function Content({ page }: { page: Page }) {
  switch (page) {
    case 'dashboard':
      return <Dashboard />
    case 'files':
    case 'folders':
      return <Files tree={page === 'folders'} />
    case 'vaults':
      return <Vaults />
    case 'encrypt':
      return <Encrypt />
    case 'security':
      return <Security />
    case 'settings':
      return <SettingsPage />
    default:
      return <Items key={page} page={page} />
  }
}

export function Shell() {
  const info = useApp((s) => s.info)!
  const vaultId = useApp((s) => s.vault)
  const page = useApp((s) => s.page)
  const accent = useApp((s) => s.accent)
  const theme = useApp((s) => s.theme)
  const ThemeIcon = THEMES.find((t) => t.id === theme)?.icon ?? Monitor
  const pkg = useApp((s) => s.pkg)
  const update = useApp((s) => !!s.update?.version)
  const vault = currentVault()
  const collapsed = !!info.ui?.nav?.collapsed
  const hidden = info.ui?.nav?.hidden ?? []
  const [away, setAway] = useState(false)

  // Privacy mode hides contents whenever the window loses focus.
  useEffect(() => {
    const blur = () => setAway(true)
    const focus = () => setAway(false)
    window.addEventListener('blur', blur)
    window.addEventListener('focus', focus)
    return () => {
      window.removeEventListener('blur', blur)
      window.removeEventListener('focus', focus)
    }
  }, [])

  const needsUnlock = !OPEN_PAGES.includes(page) && !vault?.unlocked

  return (
    <div className={cx('flex h-screen overflow-hidden bg-bg', info.ui?.privacy && away && 'blur-xl')}>
      <nav aria-label="Main" className={cx('flex shrink-0 flex-col border-r border-border bg-panel-2', collapsed ? 'w-14' : 'w-56')}>
        <div className="flex items-center gap-2 p-2">
          <Menu>
            <MenuTrigger asChild>
              <button className={cx('flex min-w-0 flex-1 items-center gap-2 rounded-lg p-1.5 text-left hover:bg-hover', collapsed && 'justify-center')} aria-label="Switch vault">
                <Logo />
                {!collapsed && (
                  <>
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-[13px] font-semibold">{vault?.name ?? 'Simple Vault'}</span>
                      <span className="block text-[11px] text-text-3">{vault?.unlocked ? 'Unlocked' : 'Locked'}</span>
                    </span>
                    <ChevronsUpDown className="size-3.5 shrink-0 text-text-3" />
                  </>
                )}
              </button>
            </MenuTrigger>
            <MenuContent>
              {info.vaults.map((v) => (
                <MenuItem
                  key={v.id}
                  onSelect={() => selectVault(v.id)}
                  icon={v.unlocked ? <LockOpen className="size-3.5" style={{ color: v.color || undefined }} /> : <Lock className="size-3.5" style={{ color: v.color || undefined }} />}
                >
                  {v.name}
                  {v.id === vaultId && <span className="ml-2 text-text-3">current</span>}
                </MenuItem>
              ))}
              <MenuSep />
              <MenuItem icon={<Plus className="size-3.5" />} onSelect={() => set({ dialog: { kind: 'new-vault' } })}>
                New vault…
              </MenuItem>
              {vault?.unlocked && (
                <MenuItem icon={<Lock className="size-3.5" />} onSelect={() => mutate(() => api.vaultLock(vault.id))}>
                  Lock {vault.name}
                </MenuItem>
              )}
            </MenuContent>
          </Menu>
        </div>
        <div className={cx('flex gap-1 px-2 pb-2', collapsed && 'flex-col items-center')}>
          <IconBtn label="Search" shortcut="Mod-k" onClick={() => runCommand('search')}>
            <Search className="size-4" />
          </IconBtn>
          <IconBtn label="Lock all vaults" shortcut="Mod-l" onClick={() => runCommand('lock')}>
            <Lock className="size-4" />
          </IconBtn>
          <Menu>
            <MenuTrigger asChild>
              <IconBtn label="Colour">
                <Palette className="size-4" />
              </IconBtn>
            </MenuTrigger>
            <MenuContent>
              {ACCENTS.map((a) => (
                <MenuItem key={a.id} icon={<span className="size-3.5 rounded-full" style={{ background: a.color }} />} onSelect={() => applyAccent(a.id)}>
                  {a.label}
                  {accent === a.id ? ' ✓' : ''}
                </MenuItem>
              ))}
            </MenuContent>
          </Menu>
          <Menu>
            <MenuTrigger asChild>
              <IconBtn label="Theme">
                <ThemeIcon className="size-4" />
              </IconBtn>
            </MenuTrigger>
            <MenuContent>
              {THEMES.map((t) => (
                <MenuItem key={t.id} icon={<t.icon className="size-3.5" />} onSelect={() => applyTheme(t.id)}>
                  {t.label}
                  {theme === t.id ? ' ✓' : ''}
                </MenuItem>
              ))}
            </MenuContent>
          </Menu>
          <IconBtn label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'} shortcut="Mod-b" onClick={() => runCommand('sidebar')}>
            <PanelLeft className="size-4" />
          </IconBtn>
        </div>
        <ul className="min-h-0 flex-1 overflow-y-auto px-2 pb-2">
          {PAGES.filter((p) => !hidden.includes(p.id)).map((p) => (
            <li key={p.id}>
              <Tip label={collapsed ? p.label : undefined} side="right">
                <button
                  aria-label={p.label}
                  aria-current={page === p.id ? 'page' : undefined}
                  onClick={() => run(() => go(p.id))}
                  className={cx(
                    'flex w-full items-center gap-2.5 rounded-md px-2.5 py-1.5 text-[13px]',
                    page === p.id ? 'bg-accent-soft font-medium text-accent-ink' : 'text-text-2 hover:bg-hover hover:text-text',
                    collapsed && 'justify-center'
                  )}
                >
                  <p.icon className="size-4 shrink-0" />
                  {!collapsed && <span className="truncate">{p.label}</span>}
                  {p.id === 'settings' && update && <span aria-label="Update available" className="ml-auto size-2 shrink-0 rounded-full bg-accent" />}
                </button>
              </Tip>
            </li>
          ))}
        </ul>
      </nav>
      <main className="min-w-0 flex-1">{pkg ? <PackageView key={pkg.token} picked={pkg} onClose={() => set({ pkg: null })} /> : needsUnlock ? <Unlock key={vaultId} /> : <Content page={page} />}</main>
    </div>
  )
}
