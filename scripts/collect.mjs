// Copies one build's installers into <out> under predictable names without spaces:
//   Simple-Vault[-Reader]_<version>_<build>.<ext>
//   node scripts/collect.mjs <target release dir> <out> <build>
import { copyFileSync, mkdirSync, readFileSync, readdirSync } from 'node:fs'
import path from 'node:path'

const [release, out, build] = process.argv.slice(2)
const version = JSON.parse(readFileSync('package.json', 'utf8')).version
const kinds = ['.AppImage', '.deb', '.rpm', '-setup.exe', '.msi', '.dmg']
const walk = (dir) => readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? (e.name === 'tools' || e.name.endsWith('.app') || e.name.endsWith('.AppDir') ? [] : walk(path.join(dir, e.name))) : [path.join(dir, e.name)]))

mkdirSync(out, { recursive: true })
for (const file of walk(path.join(release, 'bundle'))) {
  const name = path.basename(file)
  const kind = kinds.find((k) => name.endsWith(k))
  if (!kind) continue
  const app = name.includes('Reader') || name.includes('reader') ? 'Simple-Vault-Reader' : 'Simple-Vault'
  copyFileSync(file, path.join(out, `${app}_${version}_${build}${kind}`))
}
