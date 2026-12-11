import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'

const read = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8')
const allowed = (build: string) => [...(/const COMMANDS: &\[&str\] = &\[([\s\S]*?)\];/.exec(build)![1].matchAll(/"(\w+)"/g))].map((m) => m[1]).sort()
const handled = (main: string) => /generate_handler!\[([\s\S]*?)\]/.exec(main)![1].split(',').map((s) => s.trim().split('::').pop()!).filter(Boolean).sort()

// The allow-list, the registered handlers and the frontend wrapper must name the same commands:
// a command missing from any of them fails only at runtime.
describe('ipc', () => {
  it('wraps exactly the allow-listed commands', () => {
    const commands = allowed(read('../../src-tauri/build.rs'))
    expect(handled(read('../../src-tauri/src/main.rs'))).toEqual(commands)
    // The Reader gets a strict subset.
    const reader = allowed(read('../../reader/build.rs'))
    expect(handled(read('../../reader/src/main.rs'))).toEqual(reader)
    expect(reader.filter((c) => !commands.includes(c))).toEqual([])
    expect(reader.filter((c) => /vault|item|file|backup|edit|password|set_/.test(c))).toEqual([])
    expect([...read('./ipc.ts').matchAll(/call<[^(]*>\('(\w+)'/g)].map((m) => m[1]).sort()).toEqual(commands)
  })
})
