# Contributing

- `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test`, `npm test`
  and `npm run build` must pass.
- No home-made cryptography, and no change to a file format without updating
  [FILE_FORMAT.md](FILE_FORMAT.md) and keeping old files readable.
- A new command goes in the handler list, `src-tauri/build.rs` and `src/lib/ipc.ts`. It must not
  accept a path from the interface or return a secret that was not asked for.
- No telemetry, and no network request that the user has not switched on or can switch off.
- Do not show a control for something that does not work.

Contributions are licensed MIT OR Apache-2.0.
