// Simple Vault Reader: open a package, nothing else.

import '@fontsource-variable/inter'
import './styles.css'
import { useEffect } from 'react'
import { createRoot } from 'react-dom/client'
import { listen } from '@tauri-apps/api/event'
import { PackageOpen } from 'lucide-react'
import { api } from './lib/ipc'
import type { Picked } from './lib/types'
import { Btn, TooltipProvider } from './ui'
import { Dialogs } from './app/Dialogs'
import { Logo } from './app/Logo'
import { run, set, toast, useApp } from './app/store'
import { startTheme } from './app/theme'
import { PackageView } from './shared/PackageView'

const accept = (picked: Picked) => {
  if (/\.(svpack|svfile)(\.\d{3})?$/i.test(picked.names[0] ?? '')) set({ pkg: picked })
  else toast('The Reader opens .svpack and .svfile packages. Use Simple Vault for anything else.', 'error')
}

function Reader() {
  const pkg = useApp((s) => s.pkg)
  useEffect(() => {
    startTheme()
    const incoming = async () => (await api.takeIncoming()).forEach(accept)
    void run(async () => {
      await listen<{ op: number; done: number; total: number }>('progress', ({ payload }) => {
        const p = useApp.getState().progress
        if (p && p.op === payload.op) set({ progress: { ...p, done: payload.done, total: payload.total } })
      })
      await listen<Picked>('dropped', ({ payload }) => accept(payload))
      await listen('incoming', () => run(incoming))
      await incoming()
    })
  }, [])
  return (
    <TooltipProvider>
      <div className="h-screen bg-bg">
        {pkg ? (
          <PackageView key={pkg.token} picked={pkg} onClose={() => set({ pkg: null })} readOnly />
        ) : (
          <div className="flex h-full flex-col items-center justify-center gap-3 p-6 text-center">
            <Logo className="size-16" />
            <h1 className="text-[20px] font-semibold">Simple Vault Reader</h1>
            <p className="max-w-sm text-[13px] text-text-2">Open a package with its password. Drop it here, or choose it. Nothing is sent anywhere.</p>
            <Btn
              variant="primary"
              onClick={() =>
                run(async () => {
                  const p = await api.pick('open', 'Open a package', 'package')
                  if (p) accept(p)
                })
              }
            >
              <PackageOpen className="size-3.5" /> Open a package…
            </Btn>
          </div>
        )}
      </div>
      <Dialogs />
    </TooltipProvider>
  )
}

createRoot(document.getElementById('root')!).render(<Reader />)
