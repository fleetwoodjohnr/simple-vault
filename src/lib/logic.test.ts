import { describe, expect, it } from 'vitest'
import { children, under } from '../shared/PackageView'
import { accelerator, eventToShortcut, isMac } from '../app/commands'
import { bytes, eta } from './format'

const entry = (index: number, path: string, dir = false) => ({ index, path, dir, size: 1, mtime: 0 })

describe('package browsing', () => {
  const entries = [entry(0, 'docs', true), entry(1, 'docs/a.txt'), entry(2, 'docs/deep/b.txt'), entry(3, 'docs-old.txt')]
  it('lists direct children, including folders the index does not name', () => {
    expect(children(entries, '').map((c) => [c.name, c.dir])).toEqual([['docs', true], ['docs-old.txt', false]])
    expect(children(entries, 'docs').map((c) => c.name)).toEqual(['deep', 'a.txt'])
  })
  it('selects a folder without its look-alike neighbours', () => {
    expect(under(entries, ['docs'])).toEqual([0, 1, 2])
  })
})

describe('shortcuts and formats', () => {
  it('names key combinations', () => {
    const key = { key: 'L', code: 'KeyL', ctrlKey: !isMac, metaKey: isMac, altKey: false, shiftKey: true }
    expect(eventToShortcut(key)).toBe('Mod-Shift-l')
    expect(accelerator('Mod-Shift- ')).toBe('CommandOrControl+Shift+Space')
    expect(accelerator('Alt-v')).toBe('Alt+V')
  })
  it('formats sizes and time left', () => {
    expect([bytes(0), bytes(1536), bytes(300 * 1024 * 1024)]).toEqual(['0 B', '1.5 KB', '300 MB'])
    expect(eta(50, 100, 0, 10_000)).toBe('about 10 s left')
    expect(eta(0, 100, 0, 10_000)).toBe('')
  })
})
