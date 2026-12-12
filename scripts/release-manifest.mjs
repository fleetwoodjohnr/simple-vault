// Run by sign-release.sh after it has signed the installers. Verifies those signatures, then writes
// the updater feed (latest.json), the release information the app checks first (release-meta.json)
// and SHA256SUMS.
//   node scripts/release-manifest.mjs <artifacts dir> <tag> <public key file>
import { createHash, createPublicKey, verify } from 'node:crypto'
import { readFile, readdir, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { pathToFileURL } from 'node:url'

export const REPOSITORY = 'fleetwoodjohnr/simple-vault'
/** How long release information stays valid; `sign-release.sh --refresh` renews it. */
export const VALID_DAYS = 180

/** Verifies a Tauri (minisign) signature, its trusted comment, and the version it names. */
export function verifyArtifact(bytes, encodedSignature, encodedKey, expectedVersion) {
  const lines = Buffer.from(encodedSignature.trim(), 'base64').toString().trim().split('\n')
  const keyLines = Buffer.from(encodedKey.trim(), 'base64').toString().trim().split('\n')
  const sig = Buffer.from(lines[1] ?? '', 'base64')
  const key = Buffer.from(keyLines[1] ?? '', 'base64')
  if (sig.length !== 74 || key.length !== 42 || !sig.subarray(2, 10).equals(key.subarray(2, 10))) throw new Error('Invalid signing key or signature')
  const algorithm = sig.subarray(0, 2).toString()
  if (!['Ed', 'ED'].includes(algorithm)) throw new Error('Unsupported signature algorithm')
  const data = algorithm === 'ED' ? createHash('blake2b512').update(bytes).digest() : bytes
  const publicKey = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), key.subarray(10)]), format: 'der', type: 'spki' })
  if (!verify(null, data, publicKey, sig.subarray(10))) throw new Error('Artifact signature verification failed')
  const comment = lines[2]?.slice(17) ?? ''
  const global = Buffer.from(lines[3] ?? '', 'base64')
  if (global.length !== 64 || !verify(null, Buffer.concat([sig.subarray(10), Buffer.from(comment)]), publicKey, global)) throw new Error('Trusted comment signature verification failed')
  const versions = comment.split('\t').filter((f) => f.startsWith('version:'))
  if (versions.length !== 1 || versions[0].slice(8) !== expectedVersion) throw new Error('Signed artifact version does not match the release')
}

/** Which updater platforms a file name serves. The Reader does not update itself. */
export function platforms(name, version) {
  const m = name.match(/^Simple-Vault_(.+?)_(linux|windows|darwin)-(x86_64|aarch64|universal)(\.AppImage|\.deb|\.rpm|-setup\.exe|\.msi|\.app\.tar\.gz)$/)
  if (!m || m[1] !== version) return []
  const [, , os, arch, ext] = m
  const kind = { '.AppImage': 'appimage', '.deb': 'deb', '.rpm': 'rpm', '-setup.exe': 'nsis', '.msi': 'msi', '.app.tar.gz': 'app' }[ext]
  const archs = arch === 'universal' ? ['x86_64', 'aarch64'] : [arch]
  // deb and rpm copies install their own package; plain `linux-<arch>` lets other copies learn about a new version.
  return archs.flatMap((a) => [`${os}-${a}-${kind}`, ...(kind === 'appimage' ? [`${os}-${a}`] : [])])
}

export async function manifest(root, tag, pubkey, now = Math.floor(Date.now() / 1000), required = ['linux-x86_64', 'linux-aarch64', 'linux-x86_64-rpm', 'linux-x86_64-deb', 'linux-aarch64-rpm', 'linux-aarch64-deb', 'windows-x86_64-nsis', 'darwin-aarch64-app']) {
  if (!/^v\d+\.\d+\.\d+$/.test(tag)) throw new Error('Expected a vMAJOR.MINOR.PATCH tag')
  const version = tag.slice(1)
  const feed = {}
  const artifacts = {}
  for (const name of (await readdir(root)).sort()) {
    if (name.endsWith('.sig') || name.endsWith('.minisig') || ['latest.json', 'release-meta.json', 'SHA256SUMS'].includes(name)) continue
    const bytes = await readFile(path.join(root, name))
    artifacts[name] = createHash('sha256').update(bytes).digest('hex')
    const keys = platforms(name, version)
    if (!keys.length) continue
    const signature = (await readFile(path.join(root, `${name}.sig`), 'utf8')).trim()
    verifyArtifact(bytes, signature, pubkey, version)
    for (const key of keys) {
      if (feed[key]) throw new Error(`Duplicate target: ${key}`)
      feed[key] = { signature, url: `https://github.com/${REPOSITORY}/releases/download/${tag}/${name}` }
    }
  }
  const missing = required.filter((k) => !feed[k])
  if (missing.length) throw new Error(`Incomplete release, missing: ${missing.join(', ')}`)
  const notes = `Simple Vault ${version}. What changed: https://github.com/${REPOSITORY}/releases/tag/${tag}`
  await writeFile(path.join(root, 'latest.json'), JSON.stringify({ version, notes, pub_date: new Date(now * 1000).toISOString(), platforms: feed }, null, 2) + '\n')
  await writeFile(path.join(root, 'release-meta.json'), releaseMeta(version, artifacts, now))
  await writeFile(path.join(root, 'SHA256SUMS'), Object.entries(artifacts).map(([n, h]) => `${h}  ${n}`).join('\n') + '\n')
}

export function releaseMeta(version, artifacts, now) {
  // Pre-1.0 releases are betas. Every released version can update itself so far (min 0.1.0).
  const meta = { version, channel: version.startsWith('0.') ? 'beta' : 'stable', issued: now, expires: now + VALID_DAYS * 86400, min_version: '0.1.0', artifacts }
  return JSON.stringify(meta, null, 2) + '\n'
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [root, tag, key] = process.argv.slice(2)
  if (root === '--refresh') {
    // tag = the existing release-meta.json to renew in place.
    const meta = JSON.parse(await readFile(tag, 'utf8'))
    await writeFile(tag, releaseMeta(meta.version, meta.artifacts, Math.floor(Date.now() / 1000)))
  } else await manifest(root, tag, (await readFile(key, 'utf8')).trim())
}
