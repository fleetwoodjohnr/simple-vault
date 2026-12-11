//! Copying secrets: mark them as private where the system understands that, and clear them
//! later only if the clipboard still holds what was copied.

use std::sync::Mutex;

use zeroize::Zeroizing;

pub struct Clipboard {
    // Kept alive: on X11 the copied text disappears with its owner.
    inner: Mutex<Inner>,
}

struct Inner {
    board: Option<arboard::Clipboard>,
    held: Option<Zeroizing<String>>,
    generation: u64,
}

fn board(slot: &mut Option<arboard::Clipboard>) -> Result<&mut arboard::Clipboard, String> {
    if slot.is_none() {
        *slot = Some(arboard::Clipboard::new().map_err(|e| e.to_string())?);
    }
    slot.as_mut().ok_or_else(|| "clipboard unavailable".into())
}

impl Default for Clipboard {
    fn default() -> Self {
        Clipboard { inner: Mutex::new(Inner { board: None, held: None, generation: 0 }) }
    }
}

impl Clipboard {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Copies `text` and returns a ticket for [`clear`](Self::clear).
    pub fn copy_secret(&self, text: Zeroizing<String>) -> Result<u64, String> {
        let mut g = self.lock();
        let set = board(&mut g.board)?.set();
        #[cfg(target_os = "linux")]
        let set = {
            use arboard::SetExtLinux;
            set.exclude_from_history()
        };
        #[cfg(windows)]
        let set = {
            use arboard::SetExtWindows;
            set.exclude_from_history().exclude_from_cloud().exclude_from_monitoring()
        };
        #[cfg(target_os = "macos")]
        let set = {
            use arboard::SetExtApple;
            set.exclude_from_history()
        };
        set.text(text.as_str()).map_err(|e| e.to_string())?;
        g.held = Some(text);
        g.generation += 1;
        Ok(g.generation)
    }

    /// Clears if the clipboard still holds our text. With a ticket, only if nothing newer was
    /// copied since; without one (on lock or exit), whatever we last copied.
    pub fn clear(&self, ticket: Option<u64>) {
        let mut g = self.lock();
        if ticket.is_some_and(|t| t != g.generation) {
            return;
        }
        let Some(held) = g.held.take() else { return };
        if let Ok(b) = board(&mut g.board)
            && b.get_text().is_ok_and(|now| Zeroizing::new(now).as_str() == held.as_str())
        {
            let _ = b.clear();
        }
    }
}
