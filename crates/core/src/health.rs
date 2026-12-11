//! Password health, computed locally. The optional breach check sends nothing but the first five
//! characters of each password's SHA-1 (the "k-anonymity" range query); the caller does the
//! network part.

use std::collections::BTreeMap;

use serde::Serialize;
use sha1::{Digest, Sha1};
use zeroize::Zeroizing;

use crate::generate::strength;
use crate::model::{FieldKind, Item, ItemKind};
use crate::vault::Vault;
use crate::{Uuid, import, now};

const DAY: i64 = 86_400_000;
const EXPIRING_DAYS: i64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Issue {
    Weak,
    Reused,
    Duplicate,
    Expired,
    Expiring,
    Old,
    InsecureSite,
    /// Information only: many sites have no two-factor option.
    NoCode,
}

#[derive(Debug, Serialize)]
pub struct Finding {
    pub id: Uuid,
    pub title: String,
    pub issue: Issue,
    pub detail: String,
}

fn live(vault: &Vault) -> impl Iterator<Item = &Item> {
    vault.catalog.items.values().filter(|i| i.meta.trashed.is_none())
}

pub fn check(vault: &Vault) -> Vec<Finding> {
    let mut reused: BTreeMap<&str, usize> = BTreeMap::new();
    for password in live(vault).filter_map(Item::password) {
        *reused.entry(password).or_default() += 1;
    }
    let mut copies: BTreeMap<_, usize> = BTreeMap::new();
    for item in live(vault) {
        *copies.entry((import::identity(item), import::content(item))).or_default() += 1;
    }

    let now = now();
    let mut out = Vec::new();
    for item in live(vault) {
        let mut add = |issue, detail: String| out.push(Finding { id: item.meta.id, title: item.title.clone(), issue, detail });
        if let Some(password) = item.password() {
            let estimate = strength(password, &[&item.title, item.username()]);
            // zxcvbn also flags the most common passwords.
            if estimate.score < 3 {
                let why = if estimate.warning.is_empty() { "Easy to guess.".to_string() } else { estimate.warning };
                add(Issue::Weak, why);
            }
            let uses = reused.get(password).copied().unwrap_or(0);
            if uses > 1 {
                add(Issue::Reused, format!("The same password is used by {uses} records."));
            }
            let rotate = if item.rotate_days > 0 { item.rotate_days } else { vault.catalog.settings.rotate_days };
            let age = (now - item.password_changed) / DAY;
            if rotate > 0 && age >= i64::from(rotate) {
                add(Issue::Old, format!("Unchanged for {age} days; you asked to be reminded after {rotate}."));
            }
            let has_code = item.fields.iter().any(|f| f.kind == FieldKind::Totp && !f.value.is_empty());
            if item.kind == ItemKind::Login && !item.url().is_empty() && !has_code {
                add(Issue::NoCode, "No one-time code is stored. Turn on two-factor sign-in if the site offers it.".into());
            }
        }
        if item.url().trim_start().to_ascii_lowercase().starts_with("http://") {
            add(Issue::InsecureSite, "The website address is not encrypted (http).".into());
        }
        if let Some(expires) = item.expires {
            if expires < now {
                add(Issue::Expired, "Expired.".into());
            } else if expires < now + EXPIRING_DAYS * DAY {
                add(Issue::Expiring, format!("Expires in {} days.", (expires - now) / DAY + 1));
            }
        }
        if copies.get(&(import::identity(item), import::content(item))).copied().unwrap_or(0) > 1 {
            add(Issue::Duplicate, "Another record has exactly the same contents.".into());
        }
    }
    out.sort_by(|a, b| a.issue.cmp(&b.issue).then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase())));
    out
}

/// Upper-case SHA-1 of every password, for the breach range query.
pub fn password_hashes(vault: &Vault) -> Vec<(Uuid, String, Zeroizing<String>)> {
    live(vault)
        .filter_map(|i| {
            let hash = hex::encode_upper(Sha1::digest(i.password()?.as_bytes()));
            Some((i.meta.id, i.title.clone(), Zeroizing::new(hash)))
        })
        .collect()
}

/// How often `suffix` (the 35 characters after the prefix) appears in a range response of
/// `SUFFIX:COUNT` lines. Padding lines have a count of zero.
pub fn breach_count(response: &str, suffix: &str) -> u64 {
    response
        .lines()
        .filter_map(|line| line.trim().split_once(':'))
        .find(|(s, _)| s.eq_ignore_ascii_case(suffix))
        .and_then(|(_, n)| n.parse().ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Field, Meta};
    use crate::vault::tests::options;

    fn add(v: &mut Vault, title: &str, password: &str, url: &str) -> Uuid {
        let item = Item {
            meta: Meta::new(),
            title: title.into(),
            fields: vec![Field::new("Password", FieldKind::Secret, password), Field::new("Website", FieldKind::Url, url)],
            password_changed: now(),
            ..Default::default()
        };
        let id = item.meta.id;
        v.catalog.items.insert(id, item);
        id
    }

    #[test]
    fn finds_what_is_wrong_and_only_that() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut v, _) = Vault::create(tmp.path(), b"pw", &options(), "aaaaaaaa").unwrap();
        let weak = add(&mut v, "a", "password1", "http://a.test");
        let strong = "T7#qv9-Lm2!xRz4&Wp8s";
        let one = add(&mut v, "b", strong, "https://b.test");
        add(&mut v, "c", strong, "https://c.test");
        let old = add(&mut v, "d", "Gk4$nP9@wQ2^hB7*zX5m", "https://d.test");
        let item = v.catalog.items.get_mut(&old).unwrap();
        item.rotate_days = 90;
        item.password_changed = now() - 100 * DAY;
        item.expires = Some(now() - DAY);

        let found = check(&v);
        let issues = |id: Uuid| found.iter().filter(|f| f.id == id).map(|f| f.issue).collect::<Vec<_>>();
        assert_eq!(issues(weak), [Issue::Weak, Issue::InsecureSite, Issue::NoCode]);
        assert_eq!(issues(one), [Issue::Reused, Issue::NoCode]);
        assert_eq!(issues(old), [Issue::Expired, Issue::Old, Issue::NoCode]);
        // No finding repeats the password.
        assert!(found.iter().all(|f| !f.detail.contains(strong)));
    }

    #[test]
    fn range_responses() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut v, _) = Vault::create(tmp.path(), b"pw", &options(), "aaaaaaaa").unwrap();
        add(&mut v, "a", "password", "");
        let (_, _, hash) = &password_hashes(&v)[0];
        assert_eq!(hash.as_str(), "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");
        let body =
            "0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:42\r\n00000000000000000000000000000000000:0\r\n";
        assert_eq!(breach_count(body, &hash[5..]), 42);
        assert_eq!(breach_count(body, "00000000000000000000000000000000000"), 0);
        assert_eq!(breach_count(body, "FFFF"), 0);
    }
}
