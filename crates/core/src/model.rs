//! What a vault contains. The whole [`Catalog`] is encrypted at rest.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use simple_vault_crypto::Key;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::now;

pub const CATALOG_FORMAT: u32 = 1;
const ANCESTORS_KEPT: usize = 32;
const LOG_KEPT: usize = 2000;

/// Identity and revision lineage shared by everything that can be synchronised.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Meta {
    pub id: Uuid,
    pub created: i64,
    pub modified: i64,
    /// Changes on every edit.
    pub rev: Uuid,
    /// Earlier revisions, so a merge can tell "newer" from "edited on two devices".
    pub ancestors: Vec<Uuid>,
    pub trashed: Option<i64>,
    pub favorite: bool,
    pub tags: Vec<String>,
}

impl Meta {
    pub fn new() -> Self {
        let t = now();
        Meta { id: Uuid::new_v4(), created: t, modified: t, rev: Uuid::new_v4(), ..Default::default() }
    }

    pub fn touch(&mut self) {
        self.ancestors.push(self.rev);
        if self.ancestors.len() > ANCESTORS_KEPT {
            self.ancestors.remove(0);
        }
        self.rev = Uuid::new_v4();
        self.modified = now();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FieldKind {
    #[default]
    Text,
    /// Hidden until revealed.
    Secret,
    /// Hidden, several lines (private keys, recovery codes, seed phrases).
    SecretText,
    Url,
    Email,
    /// A one-time password secret or `otpauth://` URI.
    Totp,
    Multiline,
    Date,
}

impl FieldKind {
    pub fn is_secret(self) -> bool {
        matches!(self, FieldKind::Secret | FieldKind::SecretText | FieldKind::Totp)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    #[serde(default)]
    pub kind: FieldKind,
    #[serde(default)]
    pub value: Zeroizing<String>,
}

impl Field {
    pub fn new(name: &str, kind: FieldKind, value: impl Into<String>) -> Self {
        Field { name: name.into(), kind, value: Zeroizing::new(value.into()) }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ItemKind {
    #[default]
    Login,
    AppLogin,
    Wifi,
    Email,
    Bank,
    Card,
    Identity,
    License,
    ApiKey,
    SshKey,
    Database,
    Server,
    RecoveryCodes,
    Note,
    CryptoWallet,
    Totp,
    Custom,
}

impl ItemKind {
    pub const ALL: [ItemKind; 17] = [
        Self::Login,
        Self::AppLogin,
        Self::Wifi,
        Self::Email,
        Self::Bank,
        Self::Card,
        Self::Identity,
        Self::License,
        Self::ApiKey,
        Self::SshKey,
        Self::Database,
        Self::Server,
        Self::RecoveryCodes,
        Self::Note,
        Self::CryptoWallet,
        Self::Totp,
        Self::Custom,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Login => "Website login",
            Self::AppLogin => "Application login",
            Self::Wifi => "Wi-Fi password",
            Self::Email => "Email account",
            Self::Bank => "Bank account",
            Self::Card => "Payment card",
            Self::Identity => "Identity",
            Self::License => "Software license",
            Self::ApiKey => "API credential",
            Self::SshKey => "SSH key",
            Self::Database => "Database",
            Self::Server => "Server",
            Self::RecoveryCodes => "Recovery codes",
            Self::Note => "Secure note",
            Self::CryptoWallet => "Crypto wallet",
            Self::Totp => "Authentication code",
            Self::Custom => "Custom record",
        }
    }

    /// The fields a new record of this kind starts with.
    pub fn template(self) -> Vec<(&'static str, FieldKind)> {
        use FieldKind::*;
        match self {
            Self::Login => vec![("Username", Text), ("Password", Secret), ("Website", Url), ("One-time code", Totp)],
            Self::AppLogin => vec![("Application", Text), ("Username", Text), ("Password", Secret), ("One-time code", Totp)],
            Self::Wifi => vec![("Network name", Text), ("Password", Secret), ("Security", Text)],
            Self::Email => vec![("Email", Email), ("Password", Secret), ("Incoming server", Text), ("Outgoing server", Text)],
            Self::Bank => vec![
                ("Bank", Text),
                ("Username", Text),
                ("Password", Secret),
                ("Account number", Secret),
                ("Routing number", Text),
                ("PIN", Secret),
                ("Website", Url),
            ],
            Self::Card => vec![("Cardholder", Text), ("Number", Secret), ("Expiry", Text), ("Security code", Secret), ("PIN", Secret)],
            Self::Identity => vec![
                ("Full name", Text),
                ("Email", Email),
                ("Phone", Text),
                ("Address", Multiline),
                ("Date of birth", Date),
                ("National ID", Secret),
                ("Passport number", Secret),
                ("Driving licence", Secret),
            ],
            Self::License => vec![("Product", Text), ("License key", Secret), ("Licensed to", Text), ("Email", Email), ("Website", Url)],
            Self::ApiKey => vec![("Service", Text), ("Key ID", Text), ("API key", Secret), ("API secret", Secret), ("Website", Url)],
            Self::SshKey => vec![("Private key", SecretText), ("Passphrase", Secret), ("Public key", Multiline), ("Host", Text)],
            Self::Database => {
                vec![("Type", Text), ("Host", Text), ("Port", Text), ("Database", Text), ("Username", Text), ("Password", Secret)]
            }
            Self::Server => vec![("Host", Text), ("Port", Text), ("Username", Text), ("Password", Secret)],
            Self::RecoveryCodes => vec![("Service", Text), ("Codes", SecretText), ("Website", Url)],
            Self::Note | Self::Custom => vec![],
            Self::CryptoWallet => vec![("Wallet", Text), ("Address", Text), ("Seed phrase", SecretText), ("Password", Secret)],
            Self::Totp => vec![("Account", Text), ("One-time code", Totp), ("Website", Url)],
        }
    }
}

/// An encrypted object holding one version of a file's contents.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Version {
    #[serde(with = "hex::serde")]
    pub object: [u8; 16],
    /// Random, unique to this object.
    pub key: Key,
    pub size: u64,
    #[serde(with = "hex::serde")]
    pub sha256: [u8; 32],
    #[serde(default)]
    pub mtime: i64,
    /// Unix permission bits, 0 if unknown.
    #[serde(default)]
    pub mode: u32,
    pub added: i64,
    /// Text pulled from the file for content search, when that is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attachment {
    pub id: Uuid,
    pub name: String,
    pub version: Version,
}

/// A replaced secret, kept so it can be recovered.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Previous {
    pub field: String,
    pub value: Zeroizing<String>,
    pub replaced: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Item {
    #[serde(flatten)]
    pub meta: Meta,
    pub kind: ItemKind,
    pub title: String,
    #[serde(default)]
    pub fields: Vec<Field>,
    #[serde(default)]
    pub notes: Zeroizing<String>,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub attachments: Vec<Attachment>,
    #[serde(default)]
    pub history: Vec<Previous>,
    #[serde(default)]
    pub expires: Option<i64>,
    /// Remind to change the password after this many days; 0 = vault default.
    #[serde(default)]
    pub rotate_days: u32,
    #[serde(default)]
    pub password_changed: i64,
    #[serde(default)]
    pub accessed: i64,
}

impl Item {
    pub fn field(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.name.eq_ignore_ascii_case(name))
    }

    pub fn value(&self, name: &str) -> &str {
        self.field(name).map_or("", |f| f.value.as_str())
    }

    pub fn first_of(&self, kind: FieldKind) -> Option<&Field> {
        self.fields.iter().find(|f| f.kind == kind && !f.value.is_empty())
    }

    /// The main account password, if the record has one.
    pub fn password(&self) -> Option<&str> {
        self.field("Password").filter(|f| f.kind == FieldKind::Secret && !f.value.is_empty()).map(|f| f.value.as_str())
    }

    pub fn username(&self) -> &str {
        ["Username", "Email", "Network name", "Cardholder", "Full name", "Account", "Key ID", "Host", "Service", "Product", "Wallet"]
            .iter()
            .map(|n| self.field(n).filter(|f| !f.kind.is_secret()).map_or("", |f| f.value.as_str()))
            .find(|v| !v.is_empty())
            .unwrap_or("")
    }

    pub fn url(&self) -> &str {
        self.first_of(FieldKind::Url).map_or("", |f| f.value.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum NodeData {
    Dir,
    /// Newest last; never empty.
    File {
        versions: Vec<Version>,
    },
}

/// A file or folder inside the vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    #[serde(flatten)]
    pub meta: Meta,
    pub parent: Option<Uuid>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub data: NodeData,
}

impl Node {
    pub fn is_dir(&self) -> bool {
        matches!(self.data, NodeData::Dir)
    }

    pub fn current(&self) -> Option<&Version> {
        match &self.data {
            NodeData::Dir => None,
            NodeData::File { versions } => versions.last(),
        }
    }

    pub fn versions(&self) -> &[Version] {
        match &self.data {
            NodeData::Dir => &[],
            NodeData::File { versions } => versions,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Template {
    #[serde(flatten)]
    pub meta: Meta,
    pub name: String,
    #[serde(default)]
    pub category: String,
    pub fields: Vec<(String, FieldKind)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RemoteKind {
    #[default]
    Webdav,
    S3,
}

/// A WebDAV folder or S3 prefix to keep a copy of the vault in.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RemoteConfig {
    pub kind: RemoteKind,
    /// The folder's address; empty means no remote.
    pub url: String,
    /// User name, or S3 access key ID.
    pub username: String,
    /// Password, or S3 secret key.
    pub secret: String,
    /// S3 only.
    pub region: String,
    pub modified: i64,
}

impl std::fmt::Debug for RemoteConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.debug_struct("RemoteConfig").field("kind", &self.kind).field("url", &self.url).finish_non_exhaustive()
    }
}

/// Per-vault security and storage settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// 0 = never lock on inactivity.
    pub auto_lock_minutes: u32,
    pub lock_on_minimize: bool,
    /// Off: a closed window keeps running in the background, and the browser extension can fill.
    pub lock_on_close: bool,
    pub lock_on_sleep: bool,
    pub lock_on_screen_lock: bool,
    /// Ask for the password again before revealing or copying secrets.
    pub reauth_reveal: bool,
    /// Older file versions kept per file.
    pub versions_kept: u32,
    /// Days before trashed entries are removed; 0 = keep until emptied.
    pub trash_days: u32,
    /// Default password-change reminder; 0 = none.
    pub rotate_days: u32,
    /// Refuse imports that would exceed this; 0 = no limit.
    pub quota_mb: u64,
    pub activity_log: bool,
    pub index_contents: bool,
    pub modified: i64,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            auto_lock_minutes: 10,
            lock_on_minimize: false,
            lock_on_close: false,
            lock_on_sleep: true,
            lock_on_screen_lock: true,
            reauth_reveal: false,
            versions_kept: 5,
            trash_days: 30,
            rotate_days: 0,
            quota_mb: 0,
            activity_log: true,
            index_contents: false,
            modified: 0,
        }
    }
}

/// One line of the activity log. Never contains secrets or file contents.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Event {
    pub at: i64,
    pub kind: String,
    #[serde(default)]
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Catalog {
    pub format: u32,
    #[serde(default)]
    pub items: BTreeMap<Uuid, Item>,
    #[serde(default)]
    pub nodes: BTreeMap<Uuid, Node>,
    #[serde(default)]
    pub templates: BTreeMap<Uuid, Template>,
    /// Permanently deleted entries, so a merge does not bring them back.
    #[serde(default)]
    pub tombstones: BTreeMap<Uuid, i64>,
    #[serde(default)]
    pub settings: Settings,
    #[serde(default)]
    pub log: Vec<Event>,
    /// Where this vault is synced to. Kept here, encrypted, with its password.
    #[serde(default)]
    pub remote: RemoteConfig,
    /// Names of the snapshots this one supersedes.
    #[serde(default)]
    pub ancestors: Vec<String>,
}

trait Entity: Clone {
    fn meta(&self) -> &Meta;
    fn meta_mut(&mut self) -> &mut Meta;
    fn mark_conflict(&mut self);
}

macro_rules! entity {
    ($t:ty, $name:ident) => {
        impl Entity for $t {
            fn meta(&self) -> &Meta {
                &self.meta
            }
            fn meta_mut(&mut self) -> &mut Meta {
                &mut self.meta
            }
            fn mark_conflict(&mut self) {
                self.$name.push_str(" (conflicting copy)");
            }
        }
    };
}
entity!(Item, title);
entity!(Node, name);
entity!(Template, name);

/// Merges two views of one collection. Concurrent edits keep the later one and add the other as
/// a copy whose ID derives from its revision, so two devices merging independently converge.
fn merge_map<T: Entity>(into: &mut BTreeMap<Uuid, T>, other: BTreeMap<Uuid, T>, tombstones: &BTreeMap<Uuid, i64>) {
    for (id, theirs) in other {
        let Some(ours) = into.get(&id) else {
            into.insert(id, theirs);
            continue;
        };
        let (a, b) = (ours.meta(), theirs.meta());
        if a.rev == b.rev || a.ancestors.contains(&b.rev) {
            continue;
        }
        if b.ancestors.contains(&a.rev) {
            into.insert(id, theirs);
            continue;
        }
        let theirs_wins = (b.modified, b.rev) > (a.modified, a.rev);
        let mut loser = if theirs_wins { ours.clone() } else { theirs.clone() };
        if theirs_wins {
            into.insert(id, theirs);
        }
        let copy_id = loser.meta().rev;
        loser.meta_mut().id = copy_id;
        loser.mark_conflict();
        into.entry(copy_id).or_insert(loser);
    }
    // A deletion wins over anything not edited after it.
    into.retain(|id, v| tombstones.get(id).is_none_or(|&at| v.meta().modified > at));
}

impl Catalog {
    pub fn new() -> Self {
        Catalog { format: CATALOG_FORMAT, ..Default::default() }
    }

    pub fn merge(&mut self, other: Catalog) {
        for (id, at) in &other.tombstones {
            let e = self.tombstones.entry(*id).or_insert(*at);
            *e = (*e).max(*at);
        }
        let tombstones = self.tombstones.clone();
        merge_map(&mut self.items, other.items, &tombstones);
        merge_map(&mut self.nodes, other.nodes, &tombstones);
        merge_map(&mut self.templates, other.templates, &tombstones);
        if other.remote.modified > self.remote.modified {
            self.remote = other.remote;
        }
        if other.settings.modified > self.settings.modified {
            self.settings = other.settings;
        }
        self.log.extend(other.log);
        self.log.sort();
        self.log.dedup();
        self.trim_log();
        self.ancestors.extend(other.ancestors);
        self.ancestors.sort();
        self.ancestors.dedup();
        // A folder deleted on one device while something was added to it on another.
        let orphans: Vec<Uuid> =
            self.nodes.values().filter(|n| n.parent.is_some_and(|p| !self.nodes.contains_key(&p))).map(|n| n.meta.id).collect();
        for id in orphans {
            if let Some(n) = self.nodes.get_mut(&id) {
                n.parent = None;
            }
        }
    }

    pub fn trim_log(&mut self) {
        if self.log.len() > LOG_KEPT {
            self.log.drain(..self.log.len() - LOG_KEPT);
        }
    }

    /// Every object the catalog refers to.
    pub fn versions(&self) -> impl Iterator<Item = &Version> {
        self.nodes.values().flat_map(|n| n.versions()).chain(self.items.values().flat_map(|i| i.attachments.iter().map(|a| &a.version)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(title: &str) -> Item {
        Item { meta: Meta::new(), title: title.into(), ..Default::default() }
    }

    fn with(items: &[&Item]) -> Catalog {
        let mut c = Catalog::new();
        c.items = items.iter().map(|i| (i.meta.id, (*i).clone())).collect();
        c
    }

    #[test]
    fn a_newer_revision_replaces_an_older_one() {
        let old = item("old");
        let mut new = old.clone();
        new.title = "new".into();
        new.meta.touch();
        for (a, b) in [(&old, &new), (&new, &old)] {
            let mut c = with(&[a]);
            c.merge(with(&[b]));
            assert_eq!(c.items.values().map(|i| i.title.as_str()).collect::<Vec<_>>(), ["new"]);
        }
    }

    #[test]
    fn concurrent_edits_keep_both_and_converge() {
        let base = item("base");
        let (mut x, mut y) = (base.clone(), base.clone());
        x.title = "x".into();
        x.meta.touch();
        y.title = "y".into();
        y.meta.touch();
        y.meta.modified = x.meta.modified + 1;
        let mut a = with(&[&x]);
        a.merge(with(&[&y]));
        let mut b = with(&[&y]);
        b.merge(with(&[&x]));
        let titles = |c: &Catalog| c.items.iter().map(|(k, v)| (*k, v.title.clone())).collect::<Vec<_>>();
        assert_eq!(titles(&a), titles(&b));
        assert_eq!(a.items.len(), 2);
        assert_eq!(a.items[&base.meta.id].title, "y");
        // Merging again adds nothing.
        let again = a.clone();
        a.merge(again);
        assert_eq!(a.items.len(), 2);
    }

    #[test]
    fn deletion_is_not_undone_by_a_stale_copy() {
        let i = item("gone");
        let mut deleted = Catalog::new();
        deleted.tombstones.insert(i.meta.id, i.meta.modified + 5);
        let mut c = with(&[&i]);
        c.merge(deleted.clone());
        assert!(c.items.is_empty());
        deleted.merge(with(&[&i]));
        assert!(deleted.items.is_empty());
    }
}
