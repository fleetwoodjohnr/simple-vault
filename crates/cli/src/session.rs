//! The interactive session behind `unlock`. Secrets are printed only by `reveal`.

use std::io::{BufRead, Write};
use std::sync::Arc;
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::Duration;

use simple_vault_core::crypto::{Factors, Key, SlotKind};
use simple_vault_core::items::{self, Summary};
use simple_vault_core::model::FieldKind;
use simple_vault_core::otp::Otp;
use simple_vault_core::vault::Vault;
use simple_vault_core::{Error, Result, Zeroizing, now};
use simple_vault_platform::clipboard::Clipboard;

use crate::Passwords;

const CLIPBOARD_SECONDS: u64 = 30;
const HELP: &str = "\
ls [search]        list records
show N             fields of record N (secrets hidden)
copy N [field]     copy a field to the clipboard (default: Password)
otp N              copy the current one-time code
reveal N [field]   print a secret on this screen
lock               lock and leave (also: exit, end of input)";

/// Text for the screen without control characters. Names can come from an imported file, and a
/// terminal obeys some of these: they can rewrite what is on it or set the clipboard.
fn plain(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { '\u{fffd}' } else { c }).collect()
}

struct Session<'a> {
    vault: Vault,
    keyfile: &'a Option<Key>,
    passwords: &'a Passwords,
    listed: Vec<Summary>,
    clipboard: Arc<Clipboard>,
}

impl Session<'_> {
    fn list(&mut self, search: &str) {
        let wanted = (!search.is_empty()).then(|| items::search(&self.vault, search));
        self.listed = items::list(&self.vault)
            .into_iter()
            .filter(|s| s.trashed.is_none() && wanted.as_ref().is_none_or(|w| w.contains(&s.id)))
            .collect();
        self.listed.sort_by_key(|s| s.title.to_lowercase());
        for (n, s) in self.listed.iter().enumerate() {
            println!("{:>4}  {}  {}", n + 1, plain(&s.title), plain(&s.subtitle));
        }
    }

    fn record(&self, number: &str) -> Result<&simple_vault_core::model::Item> {
        let n: usize = number.parse().map_err(|_| Error::invalid("give the number from ls"))?;
        let summary =
            n.checked_sub(1).and_then(|n| self.listed.get(n)).ok_or_else(|| Error::invalid("run ls and use one of its numbers"))?;
        items::get(&self.vault, &summary.id)
    }

    /// Honors the vault's "ask again before revealing" setting.
    fn reauth(&self, ask: &mut dyn FnMut() -> Result<Zeroizing<String>>) -> Result<()> {
        if !self.vault.catalog.settings.reauth_reveal {
            return Ok(());
        }
        let password = ask()?;
        let factors = Factors::password(password.as_bytes()).with_keyfile(self.keyfile.as_ref());
        if self.vault.verify(SlotKind::Password, &factors) { Ok(()) } else { Err(Error::invalid("wrong password")) }
    }

    fn copy(&self, value: Zeroizing<String>) -> Result<()> {
        let ticket = self.clipboard.copy_secret(value).map_err(|e| Error::invalid(format!("clipboard: {e}")))?;
        let clipboard = self.clipboard.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(CLIPBOARD_SECONDS));
            clipboard.clear(Some(ticket));
        });
        println!("Copied. The clipboard is cleared in {CLIPBOARD_SECONDS} s, and when this session ends.");
        Ok(())
    }

    /// Returns false to end the session.
    fn command(&mut self, line: &str, ask: &mut dyn FnMut() -> Result<Zeroizing<String>>) -> Result<bool> {
        let (word, rest) = line.trim().split_once(' ').unwrap_or((line.trim(), ""));
        let (number, field) = rest.trim().split_once(' ').unwrap_or((rest.trim(), ""));
        let field = if field.trim().is_empty() { "Password" } else { field.trim() };
        match word {
            "" => {}
            "help" => println!("{HELP}"),
            "ls" => self.list(rest.trim()),
            "show" => {
                let item = self.record(number)?;
                println!("{} ({})", plain(&item.title), item.kind.label());
                for f in &item.fields {
                    let hidden = f.kind.is_secret() && !f.value.is_empty();
                    // Several lines stay several lines.
                    let value = if hidden { "********".into() } else { f.value.lines().map(plain).collect::<Vec<_>>().join("\n") };
                    println!("  {}: {value}", plain(&f.name));
                }
                if !item.notes.is_empty() {
                    println!("  Notes: {} characters (reveal {number} notes)", item.notes.chars().count());
                }
            }
            "copy" | "reveal" => {
                self.reauth(ask)?;
                let item = self.record(number)?;
                let value = if field.eq_ignore_ascii_case("notes") {
                    item.notes.clone()
                } else {
                    item.field(field).ok_or(Error::NotFound("that field"))?.value.clone()
                };
                if word == "copy" {
                    self.copy(value)?;
                } else {
                    println!("{}", value.as_str());
                }
            }
            "otp" => {
                self.reauth(ask)?;
                let item = self.record(number)?;
                let secret = item.fields.iter().find(|f| f.kind == FieldKind::Totp && !f.value.is_empty());
                let secret = secret.ok_or(Error::NotFound("a one-time code on that record"))?;
                let (code, _) = Otp::parse(&secret.value)?.code((now() / 1000) as u64)?;
                self.copy(Zeroizing::new(code))?;
            }
            "lock" | "exit" | "quit" => return Ok(false),
            _ => println!("Unknown command. Type help."),
        }
        Ok(true)
    }
}

pub fn run(vault: Vault, keyfile: &Option<Key>, password: Zeroizing<String>, passwords: &Passwords) -> Result<()> {
    drop(password);
    let minutes = vault.catalog.settings.auto_lock_minutes;
    println!("Unlocked {}. Type help for commands.", vault.name());
    let mut session = Session { vault, keyfile, passwords, listed: Vec::new(), clipboard: Arc::default() };

    // Input is read on another thread so that an idle session can lock itself.
    let (lines, input) = channel::<String>();
    let (more, wanted) = channel::<()>();
    std::thread::spawn(move || {
        while wanted.recv().is_ok() {
            let mut line = String::new();
            match std::io::stdin().lock().read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if lines.send(line).is_err() {
                        break;
                    }
                }
            }
        }
    });

    loop {
        print!("vault> ");
        std::io::stdout().flush()?;
        if more.send(()).is_err() {
            break;
        }
        let line = if minutes == 0 {
            input.recv().map_err(|_| RecvTimeoutError::Disconnected)
        } else {
            input.recv_timeout(Duration::from_secs(u64::from(minutes) * 60))
        };
        let line = match line {
            Ok(line) => line,
            Err(RecvTimeoutError::Timeout) => {
                println!("\nLocked after {minutes} minutes without input.");
                break;
            }
            Err(RecvTimeoutError::Disconnected) => break,
        };
        // The reader thread is idle between lines, so a password prompt has the terminal to itself.
        let mut ask = || session_password(session.passwords);
        match session.command(&line, &mut ask) {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => println!("{e}"),
        }
    }
    session.clipboard.clear(None);
    println!("Locked.");
    Ok(())
}

fn session_password(passwords: &Passwords) -> Result<Zeroizing<String>> {
    passwords.read("Master password")
}

#[cfg(test)]
mod tests {
    #[test]
    fn names_cannot_command_the_terminal() {
        assert_eq!(super::plain("Bänk\x1b]52;c;aGk=\x07\u{9b}2J\r\n"), "Bänk\u{fffd}]52;c;aGk=\u{fffd}\u{fffd}2J\u{fffd}\u{fffd}");
    }
}
