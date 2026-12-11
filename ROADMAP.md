# Roadmap

Planned before 1.0, none of it in the current release:

- Try imports against real exports from each supported product.
- Try Windows Hello unlock on real hardware.
- Try security-key unlock with real keys; support it on Windows and macOS.
- Drives: saving files into them (they are read-only), and Windows.
- Browser extension: try it in Chrome, Edge, Brave and Firefox; support Windows and macOS; store listings (a store gives the extension a new ID, which the app and the host manifests must then also accept).
- Try WebDAV and S3 sync against real servers; reclaim space on them.
- Fuzzing, large-file testing, distribution testing.
- A tray icon in the Flatpak (its runtime has no appindicator library).

Not planned until the tools exist: Apple Touch ID and a macOS virtual drive (both need an Apple
developer certificate and a Mac to test).
