# Building

Needs Rust (stable), Node 24, and the [Tauri system packages](https://tauri.app/start/prerequisites/)
(Linux: WebKitGTK 4.1, GTK 3, librsvg; Ayatana AppIndicator for the tray; the udev headers for
security keys).

```sh
npm ci
npm test                     # interface tests
cargo test --workspace       # core, crypto and known-answer tests
npm run build
cargo run -p simple-vault --features tauri/custom-protocol
cargo run -p simple-vault-reader --features tauri/custom-protocol
```

For development with reload: `(cd src-tauri && npx tauri dev)`.
Installers: `(cd src-tauri && npx tauri build)` and `(cd reader && npx tauri build)`.
On recent distributions the AppImage tool may need `NO_STRIP=true`.

## Tests on the real apps (Linux)

`e2e/run.sh` drives both apps in a virtual display through the main workflows.
`scripts/update-rehearsal.sh` builds two versions and performs a real self-update, including the
cases that must be refused. Both need `tauri-driver`, `WebKitWebDriver`, `Xvfb` and
`dbus-run-session`, and use a temporary home directory.

`scripts/release-smoke.sh` uses a published AppImage, optionally updating it; run it through the
"Verify release" workflow, because the driver must match the WebKit inside the AppImage.

## Releasing

1. Set the version in `Cargo.toml`, `package.json` and both `tauri.conf.json` files; update
   `CHANGELOG.md` and `RELEASE_NOTES.md`; commit.
2. Tag `vX.Y.Z` and push the tag. CI builds everything and creates a **draft** release with
   provenance.
3. On the computer holding the key: `scripts/sign-release.sh vX.Y.Z`. It verifies the checksums
   and provenance, has Mozilla sign the Firefox extension, signs, publishes and updates the beta
   feed. Start the draft's AppImage once
   before signing it.
4. Run the "Verify release" workflow with the previous version and `update_to` the new one.

Release information expires after 180 days; renew it with
`scripts/sign-release.sh --refresh vX.Y.Z`. Until renewed, copies report that they cannot confirm
updates and will not install by themselves.

### Firefox extension

Firefox only keeps an extension Mozilla has signed. The release script submits it unlisted (not
shown in Mozilla's store). Create an account at addons.mozilla.org, generate API credentials
(Developer Hub → *Manage API Keys*) and put them in `~/.config/simple-vault-release/amo.env`:

```sh
WEB_EXT_API_KEY=user:...
WEB_EXT_API_SECRET=...
```

Mozilla signs each version once. The signed file is kept in `firefox/` beside the keys and reused;
if signing times out, download the file from the Developer Hub once it is approved, save it there
as `simple-vault-X.Y.Z.xpi` and run the script again.

To try an unsigned extension while developing: `about:debugging` → *This Firefox* → *Load
Temporary Add-on*, then `extension/manifest.json`.

### Keys

The private keys live in `~/.config/simple-vault-release/` (`active.key`, `spare.key`), outside
the repository, without a passphrase. **Back them up somewhere offline.** If the active key is
lost or exposed, sign the next release with the spare, embed a new spare, and move on. If both
are lost, installed copies can no longer update themselves.
