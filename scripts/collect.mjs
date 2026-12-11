// Copies one app's installers into <out> under predictable names without spaces:
//   Simple-Vault[-Reader]_<version>_<build>.<ext>
//   node scripts/collect.mjs <target release dir> <out> <build> <Simple-Vault|Simple-Vault-Reader> <bundles>
// Run it right after building that app: the bundler empties some folders on the next build.
// Fails if an installer asked for in <bundles> is missing.
import { copyFileSync, mkdirSync, readFileSync, readdirSync } from 'node:fs'
import path from 'node:path'

const [release, out, build, app, bundles] = process.argv.slice(2)
const version = JSON.parse(readFileSync('package.json', 'utf8')).version
// `app` (the macOS bundle folder) is archived by the workflow, not copied here.
const kinds = { appimage: '.AppImage', deb: '.deb', rpm: '.rpm', nsis: '-setup.exe', msi: '.msi', dmg: '.dmg' }
const walk = (dir) => readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? (e.name === 'tools' || e.name.endsWith('.app') || e.name.endsWith('.AppDir') ? [] : walk(path.join(dir, e.name))) : [path.join(dir, e.name)]))
const reader = app === 'Simple-Vault-Reader'
const files = walk(path.join(release, 'bundle')).filter((f) => /reader/i.test(path.basename(f)) === reader)

mkdirSync(out, { recursive: true })
for (const bundle of bundles.split(',').filter((b) => b !== 'app')) {
  const suffix = kinds[bundle]
  const found = files.filter((f) => f.endsWith(suffix))
  if (!suffix || found.length !== 1) throw new Error(`${app}: expected one ${bundle} installer, found ${found.length}`)
  copyFileSync(found[0], path.join(out, `${app}_${version}_${build}${suffix}`))
}
