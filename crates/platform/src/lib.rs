//! Operating-system integration. Everything here reduces exposure; nothing here can protect
//! against a compromised system.

#![deny(unsafe_code)]

pub mod clipboard;
#[cfg(windows)]
pub mod hello;
pub mod keyring;
pub mod session_watch;

/// Whether a system tray can be created. The Linux tray code aborts the process when none of
/// these libraries loads, so ask first.
pub fn tray_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        ["libayatana-appindicator3.so.1", "libappindicator3.so.1", "libayatana-appindicator3.so", "libappindicator3.so"].iter().any(
            |name| {
                // SAFETY: loading runs the library's initialisers; the tray loads these same ones.
                // It is never unloaded, which GTK-based libraries do not survive.
                #[allow(unsafe_code)]
                unsafe { libloading::Library::new(name) }.map(std::mem::forget).is_ok()
            },
        )
    }
    #[cfg(not(target_os = "linux"))]
    true
}

/// Stops crash dumps of this process from carrying decrypted data to disk, and on Linux stops
/// other unprivileged processes from attaching a debugger to it. Best effort.
pub fn harden_process() {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, Rlimit, setrlimit};
        let _ = setrlimit(Resource::Core, Rlimit { current: Some(0), maximum: Some(0) });
    }
    #[cfg(target_os = "linux")]
    {
        let _ = rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);
    }
}
