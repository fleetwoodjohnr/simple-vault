// Fails unless the tag matches package.json, Cargo.toml, both Tauri configs and the extension.
import { readFileSync } from 'node:fs'
const json = (path) => JSON.parse(readFileSync(path, 'utf8')).version
const versions = {
  'package.json': json('package.json'),
  'Cargo.toml': readFileSync('Cargo.toml', 'utf8').match(/^version = "([^"]+)"/m)?.[1],
  'src-tauri/tauri.conf.json': json('src-tauri/tauri.conf.json'),
  'reader/tauri.conf.json': json('reader/tauri.conf.json'),
  'extension/manifest.json': json('extension/manifest.json'),
}
const tag = process.env.RELEASE_TAG || `v${versions['package.json']}`
if (!/^v\d+\.\d+\.\d+$/.test(tag)) throw new Error(`${tag} isn't vMAJOR.MINOR.PATCH`)
const wrong = Object.entries(versions).filter(([, v]) => `v${v}` !== tag)
if (wrong.length) throw new Error(`${tag} doesn't match ${wrong.map(([f, v]) => `${f} (${v})`).join(', ')}`)
console.log(`Versions match ${tag}`)
