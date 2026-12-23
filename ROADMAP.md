# Roadmap

Planned, none of it in the current release:

- Try imports against real exports from each supported product.
- Try Windows Hello unlock on real hardware.
- Try security-key unlock with real keys; support it on Windows and macOS.
- Drives: try them with common editors and file managers.
- A Windows drive. Not built. The available Rust wrapper for Dokan links the driver’s library at
  program start (the app would not run without Dokan installed), does not build for ARM64 and
  rests on old, lightly maintained dependencies. It needs a binding that loads the library only
  when a drive is opened, and a Windows computer with the Dokan driver to test it on.
- Browser extension: try it in Chrome, Edge, Brave (including the Flatpak) and Firefox (including Snap and Flatpak), and on Windows and macOS; store listings (a store gives the extension a new ID, which the app and the host manifests must then also accept).
- Browser extension in Safari. Not built: Safari only runs an extension packaged inside a Mac app built with Xcode, which talks to the app differently, and a normal install needs a paid Apple developer account.
- Try WebDAV and S3 sync against hosted services; reclaim space on them.
- Longer fuzzing runs; more hardware and distributions.
- A tray icon in the Flatpak (its runtime has no appindicator library).

Not planned until the tools exist: Apple Touch ID and a macOS virtual drive (both need an Apple
developer certificate and a Mac to test).
