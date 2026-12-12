//! Which saved logins belong to a web page, for the browser extension. The rules are strict on
//! purpose: a wrong answer hands a password to the wrong site.

use serde::Serialize;
use url::{Host, Url};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::items::{self, FieldInput, ItemInput};
use crate::model::{FieldKind, Item, ItemKind};
use crate::otp::{Moving, Otp};
use crate::vault::Vault;
use crate::{Error, Result, now};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Match {
    /// The saved host and port.
    Exact,
    /// Another host under the same registrable domain (per the Public Suffix List).
    SameSite,
}

struct Site {
    secure: bool,
    host: String,
    port: Option<u16>,
    /// The registrable domain; none for addresses, single names and bare public suffixes.
    domain: Option<String>,
}

fn site(address: &str) -> Option<Site> {
    let address = address.trim();
    let url = if address.contains("://") { Url::parse(address) } else { Url::parse(&format!("https://{address}")) }.ok()?;
    let secure = match url.scheme() {
        "https" => true,
        "http" => false,
        _ => return None,
    };
    let (host, domain) = match url.host()? {
        Host::Domain(name) => {
            let name = name.trim_end_matches('.');
            (name.to_string(), psl::domain_str(name).map(str::to_string))
        }
        address => (address.to_string(), None),
    };
    Some(Site { secure, host, port: url.port(), domain })
}

/// Whether credentials saved for `saved` may be offered on `page`.
pub fn relation(saved: &str, page: &str) -> Option<Match> {
    let (saved, page) = (site(saved)?, site(page)?);
    if saved.secure && !page.secure {
        return None;
    }
    if saved.host == page.host && saved.port == page.port {
        return Some(Match::Exact);
    }
    // A different host never gets credentials over an unencrypted connection.
    (page.secure && saved.domain.is_some() && saved.domain == page.domain).then_some(Match::SameSite)
}

/// Single-character edits between two names, counting no further than 2.
fn distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    if a.len().abs_diff(b.len()) > 1 {
        return 2;
    }
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.iter().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, y) in b.iter().enumerate() {
            let next = (diagonal + usize::from(x != y)).min(row[j] + 1).min(row[j + 1] + 1);
            diagonal = row[j + 1];
            row[j + 1] = next;
        }
    }
    row[b.len()].min(2)
}

/// Whether `page` belongs to someone else but could be mistaken for the site of `saved`.
fn lookalike(saved: &str, page: &str) -> bool {
    let (Some(saved), Some(page)) = (site(saved), site(page)) else { return false };
    let Some(real) = saved.domain else { return false };
    if page.domain.as_deref() == Some(&real) {
        return false;
    }
    let shown = |name: &str| idna::domain_to_unicode(name).0;
    let (real, host) = (shown(&real), shown(&page.host));
    let theirs = shown(page.domain.as_deref().unwrap_or(&page.host));
    let name = real.split('.').next().unwrap_or(&real);
    // Short names turn up by chance.
    name.chars().count() >= 4 && (host.split(['.', '-']).any(|part| part == name) || distance(&real, &theirs) == 1)
}

#[derive(Debug, Serialize)]
pub struct Suggestion {
    pub id: Uuid,
    pub title: String,
    pub username: String,
    /// The host the record was saved for.
    pub host: String,
    pub exact: bool,
    pub password: bool,
    pub code: bool,
}

fn addresses(item: &Item) -> impl Iterator<Item = &str> {
    item.fields.iter().filter(|f| f.kind == FieldKind::Url && !f.value.is_empty()).map(|f| f.value.as_str())
}

/// The closest way one of the record's addresses matches `page`, with that address.
pub fn item_match<'a>(item: &'a Item, page: &str) -> Option<(Match, &'a str)> {
    if item.meta.trashed.is_some() {
        return None;
    }
    addresses(item).filter_map(|saved| relation(saved, page).map(|m| (m, saved))).min_by_key(|(m, _)| *m != Match::Exact)
}

/// Records usable on `page`, exact matches first. No secrets.
pub fn suggestions(vault: &Vault, page: &str) -> Vec<Suggestion> {
    let mut found: Vec<Suggestion> = vault
        .catalog
        .items
        .values()
        .filter_map(|item| {
            let (matched, saved) = item_match(item, page)?;
            let (password, code) = (item.password().is_some(), item.first_of(FieldKind::Totp).is_some_and(|f| !f.value.is_empty()));
            (password || code).then(|| Suggestion {
                id: item.meta.id,
                title: item.title.clone(),
                username: item.username().to_string(),
                host: site(saved).map(|s| s.host).unwrap_or_default(),
                exact: matched == Match::Exact,
                password,
                code,
            })
        })
        .collect();
    found.sort_by_key(|s| (!s.exact, s.title.to_lowercase()));
    found
}

/// Why a page with no match deserves suspicion, if it does.
pub fn warning(vault: &Vault, page: &str) -> Option<String> {
    let here = site(page)?;
    let saved = || vault.catalog.items.values().filter(|i| i.meta.trashed.is_none()).flat_map(addresses);
    if saved().any(|a| relation(a, page).is_some()) {
        return None;
    }
    if !here.secure && saved().filter_map(site).any(|s| s.secure && s.host == here.host) {
        return Some(format!("This page of {} is not encrypted. Your login was saved for the https:// address.", here.host));
    }
    let real = saved().find(|a| lookalike(a, page)).and_then(site)?;
    Some(format!("This is {}, not {}. It looks similar to a site you have a login for, but it is a different one.", here.host, real.host))
}

/// The record, only if it was saved for this page. Every secret goes through here.
fn usable<'a>(vault: &'a Vault, id: &Uuid, page: &str) -> Result<&'a Item> {
    let item = items::get(vault, id)?;
    item_match(item, page).ok_or_else(|| Error::invalid("that record was not saved for this site"))?;
    Ok(item)
}

/// User name and password to fill into `page`.
pub fn login(vault: &Vault, id: &Uuid, page: &str) -> Result<(String, Zeroizing<String>)> {
    let item = usable(vault, id, page)?;
    let password = item.password().ok_or(Error::NotFound("a password in that record"))?;
    Ok((item.username().to_string(), Zeroizing::new(password.to_string())))
}

/// The record a login typed into `page` belongs to: the one with this user name, or the only one
/// when none was typed. Its title, and whether it already has this password.
pub fn known(vault: &Vault, page: &str, username: &str, password: &str) -> Option<(Uuid, String, bool)> {
    let saved: Vec<&Item> = vault.catalog.items.values().filter(|i| i.password().is_some() && item_match(i, page).is_some()).collect();
    let only = if username.is_empty() && saved.len() == 1 { saved.first() } else { None };
    let item = saved.iter().find(|i| i.username() == username).or(only)?;
    Some((item.meta.id, item.title.clone(), item.password() == Some(password)))
}

/// The record's current time-based code.
pub fn code(vault: &Vault, id: &Uuid, page: &str) -> Result<String> {
    let item = usable(vault, id, page)?;
    let secret = item.first_of(FieldKind::Totp).filter(|f| !f.value.is_empty()).ok_or(Error::NotFound("a one-time code in that record"))?;
    let otp = Otp::parse(&secret.value)?;
    if matches!(otp.moving, Moving::Counter(_)) {
        return Err(Error::invalid("counter-based codes are used from Simple Vault"));
    }
    Ok(otp.code(u64::try_from(now() / 1000).unwrap_or(0))?.0)
}

/// Saves a login seen on `page`: as a new record, or as the new password of `id`.
pub fn capture(vault: &mut Vault, page: &str, username: &str, password: Zeroizing<String>, id: Option<Uuid>) -> Result<Uuid> {
    let here = Url::parse(page).ok().filter(|u| matches!(u.scheme(), "http" | "https") && u.host().is_some());
    let here = here.ok_or_else(|| Error::invalid("only web pages have logins to save"))?;
    if password.is_empty() || password.len() > 4096 || username.len() > 1024 {
        return Err(Error::invalid("there is no password to save, or it is too long"));
    }
    let field = |name: &str, kind, value: Option<Zeroizing<String>>| FieldInput { name: name.into(), kind, value, previous: None };
    let input = match id {
        Some(id) => {
            let item = usable(vault, &id, page)?;
            if item.password() == Some(password.as_str()) {
                return Ok(id);
            }
            let mut fields: Vec<FieldInput> =
                item.fields.iter().filter(|f| !f.name.eq_ignore_ascii_case("password")).map(|f| field(&f.name, f.kind, None)).collect();
            fields.push(field("Password", FieldKind::Secret, Some(password)));
            ItemInput {
                id: Some(id),
                kind: item.kind,
                title: item.title.clone(),
                fields,
                notes: item.notes.clone(),
                category: item.category.clone(),
                tags: item.meta.tags.clone(),
                favorite: item.meta.favorite,
                expires: item.expires,
                rotate_days: item.rotate_days,
            }
        }
        None => ItemInput {
            kind: ItemKind::Login,
            title: here.host_str().unwrap_or_default().to_string(),
            fields: vec![
                field("Username", FieldKind::Text, Some(Zeroizing::new(username.to_string()))),
                field("Password", FieldKind::Secret, Some(password)),
                field("Website", FieldKind::Url, Some(Zeroizing::new(here.origin().ascii_serialization()))),
            ],
            ..Default::default()
        },
    };
    items::save(vault, input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_right_site_is_offered() {
        use Match::{Exact, SameSite};
        let table: &[(&str, &str, Option<Match>)] = &[
            ("https://example.com", "https://example.com/login?x=1", Some(Exact)),
            ("example.com", "https://EXAMPLE.com./", Some(Exact)),
            ("https://example.com", "https://login.example.com/", Some(SameSite)),
            ("https://example.com", "http://example.com/", None),
            ("https://example.com", "https://example.com.evil.net/", None),
            ("https://example.com", "https://evil-example.com/", None),
            ("https://example.com", "https://example.com@evil.net/", None),
            ("https://example.com", "https://example.com:8443/", Some(SameSite)),
            ("https://a.github.io", "https://b.github.io/", None),
            ("https://github.io", "https://a.github.io/", None),
            ("https://x.co.uk", "https://y.co.uk/", None),
            ("https://www.x.co.uk", "https://x.co.uk/", Some(SameSite)),
            ("http://192.168.1.1", "http://192.168.1.1/admin", Some(Exact)),
            ("http://192.168.1.1", "http://192.168.1.2/", None),
            ("http://127.0.0.1:8000", "http://127.0.0.1:9000/", None),
            ("http://localhost:3000", "http://localhost:3000/", Some(Exact)),
            ("http://example.com", "https://example.com/", Some(Exact)),
            ("http://example.com", "http://www.example.com/", None),
            ("https://bücher.example", "https://xn--bcher-kva.example/", Some(Exact)),
            ("https://example.com", "file:///etc/passwd", None),
            ("https://example.com", "chrome://settings", None),
        ];
        for (saved, page, expected) in table {
            assert_eq!(relation(saved, page), *expected, "{saved} on {page}");
        }
    }

    #[test]
    fn imitations_are_called_out() {
        for page in ["https://paypa1.com", "https://paypal.com.evil.net", "https://paypal-secure.net", "https://pаypal.com"] {
            assert!(lookalike("https://paypal.com", page), "{page}");
        }
        for page in ["https://www.paypal.com", "https://example.org", "https://pineapple.com"] {
            assert!(!lookalike("https://paypal.com", page), "{page}");
        }
        assert!(!lookalike("https://apple.com", "https://pineapple.com"));
    }

    #[test]
    fn secrets_only_for_the_saved_site() {
        use crate::crypto::{Cipher, Profile};
        use crate::vault::CreateOptions;
        let tmp = tempfile::tempdir().unwrap();
        let options = CreateOptions { cipher: Cipher::Aes256Gcm, kdf: Profile::Performance.kdf(), keyfile: None, recovery: false };
        let (mut vault, _) = Vault::create(&tmp.path().join("v"), b"password", &options, "aaaaaaaa").unwrap();
        let page = "https://example.com/login";
        let secret = |s: &str| Zeroizing::new(s.to_string());
        let id = capture(&mut vault, page, "me", secret("first"), None).unwrap();
        assert_eq!(suggestions(&vault, page).len(), 1);
        assert_eq!(login(&vault, &id, page).unwrap(), ("me".into(), secret("first")));
        assert!(login(&vault, &id, "https://evil.net/").is_err());
        assert_eq!(known(&vault, page, "me", "first"), Some((id, "example.com".into(), true)));
        assert_eq!(known(&vault, page, "me", "other"), Some((id, "example.com".into(), false)));
        assert_eq!(known(&vault, page, "", "other").map(|k| k.0), Some(id), "the only login, when no name was typed");
        assert!(known(&vault, page, "you", "first").is_none());
        assert!(known(&vault, "https://evil.net/", "me", "first").is_none());
        assert!(capture(&mut vault, "https://evil.net/", "me", secret("second"), Some(id)).is_err());
        capture(&mut vault, page, "me", secret("second"), Some(id)).unwrap();
        assert_eq!(login(&vault, &id, page).unwrap().1, secret("second"));
        assert_eq!(items::get(&vault, &id).unwrap().history[0].value, secret("first"), "the old password is kept");
        assert!(code(&vault, &id, page).is_err(), "no code in this record yet");
        let set_code = |vault: &mut Vault, value: &str| {
            let item = vault.catalog.items.get_mut(&id).unwrap();
            item.fields.retain(|f| f.kind != FieldKind::Totp);
            item.fields.push(crate::model::Field::new("One-time code", FieldKind::Totp, value));
        };
        set_code(&mut vault, "JBSWY3DPEHPK3PXP");
        let given = code(&vault, &id, page).unwrap();
        let seconds = u64::try_from(now() / 1000).unwrap();
        let otp = Otp::parse("JBSWY3DPEHPK3PXP").unwrap();
        // The window may have turned over between the two readings.
        assert!([seconds, seconds - 30].iter().any(|t| otp.code(*t).unwrap().0 == given), "{given}");
        assert!(code(&vault, &id, "https://evil.net/").is_err());
        set_code(&mut vault, "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1");
        assert!(code(&vault, &id, page).is_err(), "counter codes stay in the app");
        items::set_trashed(&mut vault, &[id], true).unwrap();
        assert!(suggestions(&vault, page).is_empty() && login(&vault, &id, page).is_err());
    }
}
