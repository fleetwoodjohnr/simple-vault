//! Which saved logins belong to a web page, for the browser extension. The rules are strict on
//! purpose: a wrong answer hands a password to the wrong site.

use serde::Serialize;
use url::{Host, Url};
use uuid::Uuid;

use crate::model::{FieldKind, Item};
use crate::vault::Vault;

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
}
