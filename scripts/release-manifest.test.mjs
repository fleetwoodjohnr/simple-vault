import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { test } from 'node:test'
import { manifest, platforms } from './release-manifest.mjs'

test('names map to updater platforms; the Reader and portable copies do not', () => {
  assert.deepEqual(platforms('Simple-Vault_1.0.0_linux-x86_64.AppImage', '1.0.0'), ['linux-x86_64-appimage', 'linux-x86_64'])
  assert.deepEqual(platforms('Simple-Vault_1.0.0_darwin-universal.app.tar.gz', '1.0.0'), ['darwin-x86_64-app', 'darwin-aarch64-app'])
  assert.deepEqual(platforms('Simple-Vault-Reader_1.0.0_linux-x86_64.AppImage', '1.0.0'), [])
  assert.deepEqual(platforms('Simple-Vault_0.9.0_linux-x86_64.AppImage', '1.0.0'), [])
  assert.deepEqual(platforms('Simple-Vault_1.0.0_linux-x86_64.deb', '1.0.0'), ['linux-x86_64-deb'])
  assert.deepEqual(platforms('Simple-Vault_1.0.0_linux-aarch64.rpm', '1.0.0'), ['linux-aarch64-rpm'])
  assert.deepEqual(platforms('Simple-Vault-Reader_1.0.0_linux-x86_64.rpm', '1.0.0'), [])
  assert.deepEqual(platforms('Simple-Vault_1.0.0_linux-x86_64-portable.tar.gz', '1.0.0'), [])
})

test('signed installers make a feed and release information; a changed one is refused', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'sv-manifest-'))
  const keys = await mkdtemp(path.join(tmpdir(), 'sv-keys-'))
  try {
    // Run the CLI with node directly: a Windows shell would drop the empty password argument.
    const cli = createRequire(import.meta.url).resolve('@tauri-apps/cli/tauri.js')
    const tauri = (...args) => execFileSync(process.execPath, [cli, 'signer', ...args], { stdio: 'pipe' })
    tauri('generate', '--ci', '-p', '', '-w', path.join(keys, 't.key'))
    const name = 'Simple-Vault_0.2.0_linux-x86_64.AppImage'
    await writeFile(path.join(dir, name), 'app')
    tauri('sign', '-f', path.join(keys, 't.key'), '-p', '', '--app-version', '0.2.0', path.join(dir, name))
    const pubkey = await readFile(path.join(keys, 't.key.pub'), 'utf8')
    await manifest(dir, 'v0.2.0', pubkey, 1_800_000_000, ['linux-x86_64'])
    const meta = JSON.parse(await readFile(path.join(dir, 'release-meta.json'), 'utf8'))
    assert.equal(meta.channel, 'beta')
    assert.equal(meta.expires - meta.issued, 180 * 86400)
    assert.equal(meta.artifacts[name].length, 64)
    await assert.rejects(manifest(dir, 'v0.3.0', pubkey, 0, ['linux-x86_64']), /missing/)
    await writeFile(path.join(dir, name), 'apq')
    await assert.rejects(manifest(dir, 'v0.2.0', pubkey, 0, ['linux-x86_64']), /signature/i)
  } finally {
    await rm(dir, { recursive: true, force: true })
    await rm(keys, { recursive: true, force: true })
  }
})
