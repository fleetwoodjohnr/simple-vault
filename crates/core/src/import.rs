//! Imports from other password managers: parse, preview, then apply in one atomic save.
//! Anything a format has that we have no place for is kept as a custom field.

use std::collections::{BTreeMap, HashSet};
use std::io::{Cursor, Read};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use zeroize::Zeroizing;

use crate::model::{Field, FieldKind, Item, ItemKind, Meta, Previous};
use crate::vault::{Vault, no_progress};
use crate::{Error, Result, Uuid, now};

/// Files are read into memory, so they are bounded.
pub const MAX_FILE: u64 = 256 << 20;
const MAX_RECORDS: usize = 100_000;
const MAX_NOTES: usize = 1 << 20;

/// A record waiting to be imported, with the contents of its attachments.
#[derive(Default)]
pub struct Draft {
    pub item: Item,
    pub files: Vec<(String, Zeroizing<Vec<u8>>)>,
}

/// Where a CSV or flat JSON column goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Target {
    Title,
    Username,
    Password,
    Url,
    Notes,
    Totp,
    Category,
    Tags,
    Favorite,
    Type,
    /// Several `name: value` lines (Bitwarden's `fields` column).
    Fields,
    Field,
    Secret,
    Skip,
}

#[derive(Debug, Clone, Serialize)]
pub struct Column {
    pub name: String,
    pub target: Target,
}

pub struct Parsed {
    pub format: &'static str,
    pub drafts: Vec<Draft>,
    /// Empty unless the format has user-adjustable columns.
    pub columns: Vec<Column>,
    pub warnings: Vec<String>,
}

/// What is needed to read the file, beyond its bytes.
#[derive(Default)]
pub struct Options<'a> {
    /// For KeePass databases.
    pub password: Option<&'a str>,
    pub keyfile: Option<&'a [u8]>,
    /// Overrides the guessed column targets, in column order.
    pub mapping: Option<&'a [Target]>,
}

pub fn parse(bytes: &[u8], options: &Options) -> Result<Parsed> {
    if bytes.len() as u64 > MAX_FILE {
        return Err(Error::invalid("that file is too large to import"));
    }
    let parsed = if bytes.starts_with(&[0x03, 0xd9, 0xa2, 0x9a]) {
        kdbx(bytes, options)?
    } else if bytes.starts_with(b"PK\x03\x04") {
        one_pux(bytes)?
    } else {
        let text = std::str::from_utf8(bytes).map_err(|_| Error::invalid("that file is not a supported export"))?;
        let text = text.trim_start_matches('\u{feff}');
        match text.trim_start().chars().next() {
            Some('{' | '[') => json(text, options)?,
            _ => csv_file(text, options)?,
        }
    };
    if parsed.drafts.len() > MAX_RECORDS {
        return Err(Error::invalid("that file holds too many records"));
    }
    Ok(parsed)
}

// ---------- building records ----------

fn draft(kind: ItemKind) -> Draft {
    Draft { item: Item { meta: Meta::new(), kind, password_changed: now(), ..Default::default() }, files: Vec::new() }
}

impl Draft {
    /// Adds a field if it has a value, numbering repeated names so none overwrites another.
    fn add(&mut self, name: &str, kind: FieldKind, value: &str) {
        if value.is_empty() {
            return;
        }
        let base = if name.trim().is_empty() { "Field" } else { name.trim() };
        let mut name = base.to_string();
        let mut n = 2;
        while self.item.field(&name).is_some() {
            name = format!("{base} {n}");
            n += 1;
        }
        self.item.fields.push(Field::new(&name, kind, value));
    }

    fn note(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        if !self.item.notes.is_empty() {
            self.item.notes.push_str("\n\n");
        }
        self.item.notes.push_str(text);
    }

    fn titled(&mut self, title: &str) {
        let title = title.trim();
        let url = self.item.url().to_string();
        self.item.title = if !title.is_empty() {
            title.to_string()
        } else if !url.is_empty() {
            host(&url)
        } else {
            "Untitled".to_string()
        };
    }
}

fn host(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let rest = rest.split(['/', '?', '#']).next().unwrap_or("");
    rest.rsplit('@').next().unwrap_or("").trim_start_matches("www.").to_ascii_lowercase()
}

fn guess_kind(name: &str, value: &str) -> FieldKind {
    let name = name.to_ascii_lowercase();
    let secret = ["password", "passphrase", "secret", "pin", "cvv", "token", "private", "key", "code", "recovery", "seed"]
        .iter()
        .any(|w| name.split(|c: char| !c.is_alphanumeric()).any(|part| part == *w));
    match (secret, value.contains('\n')) {
        (true, true) => FieldKind::SecretText,
        (true, false) => FieldKind::Secret,
        (false, true) => FieldKind::Multiline,
        (false, false) => FieldKind::Text,
    }
}

// ---------- CSV and flat JSON ----------

pub(crate) fn target_for(header: &str) -> Target {
    let key: String = header.chars().filter(|c| c.is_alphanumeric()).collect::<String>().to_lowercase();
    match key.as_str() {
        "name" | "title" | "account" => Target::Title,
        "username" | "loginusername" | "loginname" | "login" | "user" => Target::Username,
        "password" | "loginpassword" => Target::Password,
        "url" | "website" | "loginuri" | "uri" => Target::Url,
        "notes" | "note" | "comments" | "extra" => Target::Notes,
        "totp" | "logintotp" | "otpauth" | "otpsecret" | "otp" => Target::Totp,
        "folder" | "group" | "grouping" | "category" => Target::Category,
        "tags" => Target::Tags,
        "favorite" | "fav" => Target::Favorite,
        "type" => Target::Type,
        "fields" => Target::Fields,
        // Browser bookkeeping with no meaning outside the program that wrote it.
        "guid" | "icon" | "reprompt" | "timelastused" => Target::Skip,
        _ => Target::Field,
    }
}

fn table(format: &'static str, headers: Vec<String>, rows: Vec<Vec<Zeroizing<String>>>, options: &Options) -> Result<Parsed> {
    let columns: Vec<Column> = headers
        .iter()
        .enumerate()
        .map(|(i, name)| Column {
            name: name.clone(),
            target: options.mapping.and_then(|m| m.get(i).copied()).unwrap_or_else(|| target_for(name)),
        })
        .collect();
    if !columns.iter().any(|c| matches!(c.target, Target::Title | Target::Password | Target::Url | Target::Notes)) {
        return Err(Error::invalid("none of the columns look like a name, password, website or note"));
    }

    let mut drafts = Vec::new();
    for row in rows {
        if row.iter().all(|v| v.trim().is_empty()) {
            continue;
        }
        let mut d = draft(ItemKind::Login);
        let mut title = "";
        let mut declared = String::new();
        for (column, value) in columns.iter().zip(&row) {
            let value = value.as_str();
            match column.target {
                Target::Title if title.is_empty() => title = value,
                Target::Title => d.add(&column.name, FieldKind::Text, value),
                Target::Username => d.add("Username", FieldKind::Text, value),
                Target::Password => d.add("Password", FieldKind::Secret, value),
                // LastPass writes this address for secure notes.
                Target::Url if value == "http://sn" => declared = "note".into(),
                Target::Url => d.add("Website", FieldKind::Url, value),
                Target::Notes => d.note(value),
                Target::Totp => d.add("One-time code", FieldKind::Totp, value),
                Target::Category => d.item.category = value.trim().to_string(),
                Target::Tags => d.item.meta.tags = value.split([',', ';']).map(str::to_string).collect(),
                Target::Favorite => d.item.meta.favorite = matches!(value, "1" | "true" | "TRUE" | "True" | "yes"),
                Target::Type => declared = value.to_lowercase(),
                Target::Fields => {
                    for line in value.lines() {
                        match line.split_once(": ") {
                            Some((name, v)) => d.add(name, guess_kind(name, v), v),
                            None => d.add("Field", FieldKind::Text, line),
                        }
                    }
                }
                Target::Field => d.add(&column.name, guess_kind(&column.name, value), value),
                Target::Secret => d.add(&column.name, if value.contains('\n') { FieldKind::SecretText } else { FieldKind::Secret }, value),
                Target::Skip => {}
            }
        }
        let has_login = ["Password", "Username", "Website", "One-time code"].iter().any(|n| d.item.field(n).is_some());
        if declared.contains("note") || (!has_login && !d.item.notes.is_empty()) {
            d.item.kind = ItemKind::Note;
        }
        d.titled(title);
        drafts.push(d);
    }

    let skipped: Vec<&str> = columns.iter().filter(|c| c.target == Target::Skip).map(|c| c.name.as_str()).collect();
    let warnings = if skipped.is_empty() { Vec::new() } else { vec![format!("Columns not imported: {}", skipped.join(", "))] };
    Ok(Parsed { format, drafts, columns, warnings })
}

fn csv_file(text: &str, options: &Options) -> Result<Parsed> {
    // The csv crate's messages can quote the data, so they are not passed on.
    let bad = |_| Error::invalid("that CSV file is malformed (a row has the wrong number of columns?)");
    let mut reader = csv::ReaderBuilder::new().flexible(false).from_reader(text.as_bytes());
    let headers: Vec<String> = reader.headers().map_err(bad)?.iter().map(str::to_string).collect();
    let rows = reader
        .records()
        .take(MAX_RECORDS + 1)
        .map(|r| r.map(|r| r.iter().map(|v| Zeroizing::new(v.to_string())).collect()).map_err(bad))
        .collect::<Result<Vec<_>>>()?;
    table("CSV", headers, rows, options)
}

fn flat(value: &Json) -> String {
    match value {
        Json::Null => String::new(),
        Json::String(s) => s.clone(),
        Json::Object(map) => map.values().map(flat).filter(|v| !v.is_empty()).collect::<Vec<_>>().join(", "),
        Json::Array(list) => list.iter().map(flat).filter(|v| !v.is_empty()).collect::<Vec<_>>().join(", "),
        other => other.to_string(),
    }
}

fn json(text: &str, options: &Options) -> Result<Parsed> {
    let value: Json = serde_json::from_str(text)?;
    if value.get("simple_vault_export").is_some() {
        return simple_vault(text);
    }
    if value.get("encrypted").and_then(Json::as_bool) == Some(true) {
        return Err(Error::invalid(
            "that Bitwarden export is encrypted; export it again as unencrypted JSON, then delete it after importing",
        ));
    }
    if value.get("items").is_some_and(Json::is_array) {
        return bitwarden(&value);
    }
    let list = value.as_array().ok_or_else(|| Error::invalid("that JSON file is not a supported export"))?;
    let mut headers: Vec<String> = Vec::new();
    for entry in list {
        let map = entry.as_object().ok_or_else(|| Error::invalid("expected a list of records in that JSON file"))?;
        for key in map.keys() {
            if !headers.contains(key) {
                headers.push(key.clone());
            }
        }
    }
    let rows = list.iter().map(|entry| headers.iter().map(|h| Zeroizing::new(flat(&entry[h.as_str()]))).collect()).collect();
    table("JSON", headers, rows, options)
}

// ---------- Bitwarden ----------

fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    value.get(key).and_then(Json::as_str).unwrap_or("")
}

fn list<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    value.get(key).and_then(Json::as_array).map_or(&[], Vec::as_slice)
}

fn bitwarden(root: &Json) -> Result<Parsed> {
    let mut folders = BTreeMap::new();
    for f in list(root, "folders").iter().chain(list(root, "collections")) {
        folders.insert(text(f, "id").to_string(), text(f, "name").to_string());
    }
    let mut drafts = Vec::new();
    for entry in list(root, "items") {
        let kind = match entry.get("type").and_then(Json::as_u64) {
            Some(2) => ItemKind::Note,
            Some(3) => ItemKind::Card,
            Some(4) => ItemKind::Identity,
            Some(5) => ItemKind::SshKey,
            _ => ItemKind::Login,
        };
        let mut d = draft(kind);
        if let Some(login) = entry.get("login") {
            d.add("Username", FieldKind::Text, text(login, "username"));
            d.add("Password", FieldKind::Secret, text(login, "password"));
            for uri in list(login, "uris") {
                d.add("Website", FieldKind::Url, text(uri, "uri"));
            }
            d.add("One-time code", FieldKind::Totp, text(login, "totp"));
        }
        if let Some(card) = entry.get("card") {
            d.add("Cardholder", FieldKind::Text, text(card, "cardholderName"));
            d.add("Number", FieldKind::Secret, text(card, "number"));
            let expiry = [text(card, "expMonth"), text(card, "expYear")];
            if expiry.iter().any(|v| !v.is_empty()) {
                d.add("Expiry", FieldKind::Text, &expiry.join("/"));
            }
            d.add("Security code", FieldKind::Secret, text(card, "code"));
            d.add("Brand", FieldKind::Text, text(card, "brand"));
        }
        if let Some(Json::Object(identity)) = entry.get("identity") {
            let get = |k: &str| identity.get(k).and_then(Json::as_str).unwrap_or("");
            let join = |keys: &[&str], sep: &str| keys.iter().map(|k| get(k)).filter(|v| !v.is_empty()).collect::<Vec<_>>().join(sep);
            d.add("Full name", FieldKind::Text, &join(&["title", "firstName", "middleName", "lastName"], " "));
            d.add("Email", FieldKind::Email, get("email"));
            d.add("Phone", FieldKind::Text, get("phone"));
            d.add(
                "Address",
                FieldKind::Multiline,
                &join(&["address1", "address2", "address3", "city", "state", "postalCode", "country"], "\n"),
            );
            d.add("National ID", FieldKind::Secret, get("ssn"));
            d.add("Passport number", FieldKind::Secret, get("passportNumber"));
            d.add("Driving licence", FieldKind::Secret, get("licenseNumber"));
            d.add("Username", FieldKind::Text, get("username"));
            d.add("Company", FieldKind::Text, get("company"));
        }
        if let Some(ssh) = entry.get("sshKey") {
            d.add("Private key", FieldKind::SecretText, text(ssh, "privateKey"));
            d.add("Public key", FieldKind::Multiline, text(ssh, "publicKey"));
            d.add("Fingerprint", FieldKind::Text, text(ssh, "keyFingerprint"));
        }
        for field in list(entry, "fields") {
            let name = text(field, "name");
            let value = field.get("value").map(flat).unwrap_or_default();
            let kind = if field.get("type").and_then(Json::as_u64) == Some(1) { FieldKind::Secret } else { FieldKind::Text };
            d.add(name, kind, &value);
        }
        for old in list(entry, "passwordHistory") {
            d.item.history.push(Previous {
                field: "Password".into(),
                value: Zeroizing::new(text(old, "password").to_string()),
                replaced: now(),
            });
        }
        d.note(text(entry, "notes"));
        d.item.category = folders.get(text(entry, "folderId")).cloned().unwrap_or_default();
        d.item.meta.favorite = entry.get("favorite").and_then(Json::as_bool).unwrap_or(false);
        d.titled(text(entry, "name"));
        drafts.push(d);
    }
    let mut warnings = Vec::new();
    if list(root, "items").iter().any(|i| !list(i, "attachments").is_empty()) {
        warnings.push("Bitwarden's JSON export does not contain attachments; add those files yourself.".into());
    }
    Ok(Parsed { format: "Bitwarden JSON", drafts, columns: Vec::new(), warnings })
}

// ---------- 1Password 1PUX ----------

fn zip_entry(archive: &mut zip::ZipArchive<Cursor<&[u8]>>, name: &str, budget: &mut u64) -> Result<Zeroizing<Vec<u8>>> {
    let entry = archive.by_name(name).map_err(|_| Error::invalid("that 1PUX file is incomplete"))?;
    let mut out = Zeroizing::new(Vec::new());
    entry.take(*budget + 1).read_to_end(&mut out)?;
    *budget = budget.checked_sub(out.len() as u64).ok_or_else(|| Error::invalid("that file expands to too much data"))?;
    Ok(out)
}

fn one_pux(bytes: &[u8]) -> Result<Parsed> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| Error::invalid("that file is not a 1PUX export"))?;
    let names: Vec<String> = archive.file_names().filter_map(|n| n.ok().map(|n| n.into_owned())).collect();
    let mut budget = MAX_FILE * 2;
    let data = zip_entry(&mut archive, "export.data", &mut budget)?;
    let root: Json = serde_json::from_slice(&data)?;

    let mut drafts = Vec::new();
    let mut warnings = Vec::new();
    for account in list(&root, "accounts") {
        for vault in list(account, "vaults") {
            let category = vault.get("attrs").map_or("", |a| text(a, "name"));
            for wrapper in list(vault, "items") {
                let entry = wrapper.get("item").unwrap_or(wrapper);
                let overview = &entry["overview"];
                let details = &entry["details"];
                let mut d = draft(match text(entry, "categoryUuid") {
                    "002" => ItemKind::Card,
                    "003" => ItemKind::Note,
                    "004" => ItemKind::Identity,
                    "100" => ItemKind::License,
                    "101" => ItemKind::Bank,
                    "102" => ItemKind::Database,
                    "109" => ItemKind::Wifi,
                    "110" => ItemKind::Server,
                    "111" => ItemKind::Email,
                    "112" => ItemKind::ApiKey,
                    "114" => ItemKind::SshKey,
                    "001" | "005" => ItemKind::Login,
                    _ => ItemKind::Custom,
                });
                for field in list(details, "loginFields") {
                    let value = text(field, "value");
                    match text(field, "designation") {
                        "username" => d.add("Username", FieldKind::Text, value),
                        "password" => d.add("Password", FieldKind::Secret, value),
                        _ => d.add(text(field, "name"), guess_kind(text(field, "name"), value), value),
                    }
                }
                d.add("Password", FieldKind::Secret, text(details, "password"));
                let urls = list(overview, "urls").iter().map(|u| text(u, "url"));
                let primary = text(overview, "url");
                let mut seen = HashSet::new();
                for url in std::iter::once(primary).chain(urls) {
                    if seen.insert(url) {
                        d.add("Website", FieldKind::Url, url);
                    }
                }
                let mut files: Vec<(String, String)> = Vec::new();
                let document = &details["documentAttributes"];
                if !text(document, "documentId").is_empty() {
                    files.push((text(document, "documentId").into(), text(document, "fileName").into()));
                }
                for section in list(details, "sections") {
                    for field in list(section, "fields") {
                        let name = text(field, "title");
                        let name = if name.is_empty() { text(field, "id") } else { name };
                        let Some((kind, value)) = field.get("value").and_then(Json::as_object).and_then(|m| m.iter().next()) else {
                            continue;
                        };
                        match kind.as_str() {
                            "file" => files.push((text(value, "documentId").into(), text(value, "fileName").into())),
                            "concealed" | "creditCardNumber" => d.add(name, FieldKind::Secret, &flat(value)),
                            "totp" => d.add("One-time code", FieldKind::Totp, &flat(value)),
                            "url" => d.add(name, FieldKind::Url, &flat(value)),
                            "email" => d.add(name, FieldKind::Email, text(value, "email_address").trim()),
                            "sshKey" => d.add("Private key", FieldKind::SecretText, text(value, "privateKey")),
                            "date" => match value.as_i64() {
                                Some(seconds) => d.add(name, FieldKind::Date, &date(seconds)),
                                None => d.add(name, FieldKind::Date, &flat(value)),
                            },
                            _ => {
                                let value = flat(value);
                                d.add(name, guess_kind(name, &value), &value);
                            }
                        }
                    }
                }
                for old in list(details, "passwordHistory") {
                    d.item.history.push(Previous {
                        field: "Password".into(),
                        value: Zeroizing::new(text(old, "value").to_string()),
                        replaced: old.get("time").and_then(Json::as_i64).map_or_else(now, |t| t.saturating_mul(1000)),
                    });
                }
                d.note(text(details, "notesPlain"));
                d.item.category = category.to_string();
                d.item.meta.tags = list(overview, "tags").iter().filter_map(Json::as_str).map(str::to_string).collect();
                d.item.meta.favorite = entry.get("favIndex").and_then(Json::as_i64).unwrap_or(0) > 0;
                if text(entry, "state") == "archived" {
                    d.item.meta.tags.push("archived".into());
                }
                if let Some(t) = entry.get("createdAt").and_then(Json::as_i64) {
                    d.item.meta.created = t.saturating_mul(1000);
                }
                d.titled(text(overview, "title"));
                for (id, name) in files {
                    let prefix = format!("files/{id}");
                    match names.iter().find(|n| !id.is_empty() && n.starts_with(&prefix)) {
                        Some(path) => d.files.push((name, zip_entry(&mut archive, path, &mut budget)?)),
                        None => warnings.push(format!("{}: the attachment {name} is not in the export", d.item.title)),
                    }
                }
                drafts.push(d);
            }
        }
    }
    Ok(Parsed { format: "1Password 1PUX", drafts, columns: Vec::new(), warnings })
}

/// `YYYY-MM-DD` for a Unix time in seconds (Howard Hinnant's civil-from-days).
pub(crate) fn date(seconds: i64) -> String {
    let z = seconds.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{month:02}-{day:02}", yoe + era * 400 + i64::from(month <= 2))
}

// ---------- KeePass ----------

/// The most a KeePass file may ask for. Far above what KeePass and KeePassXC choose, and still
/// something a computer can do.
const KDBX_MEMORY: u64 = 4 << 30;
/// Memory times passes, in bytes.
const KDBX_WORK: u64 = 256 << 30;
const KDBX_PASSES: u64 = 100_000;
const KDBX_LANES: u64 = 64;
const KDBX_ROUNDS: u64 = 4_000_000_000;

/// The next `n` bytes as a little-endian number, and what follows them.
fn number(bytes: &[u8], n: usize) -> Option<(u64, &[u8])> {
    let (head, rest) = bytes.split_at_checked(n)?;
    Some((head.iter().rev().fold(0, |value, &b| value << 8 | u64::from(b)), rest))
}

/// A length of `n` bytes and the block it announces, then what follows.
fn block(bytes: &[u8], n: usize) -> Option<(&[u8], &[u8])> {
    let (len, rest) = number(bytes, n)?;
    rest.split_at_checked(usize::try_from(len).ok()?)
}

/// Checks the header of a KeePass file, `None` if it must not be opened. The `keepass` crate trusts
/// it, although at that point nothing has been authenticated: it stops the program when a field is
/// too short for its number, and derives the key with whatever memory and time the file names.
// ponytail: this covers what is read before the password is checked. A file whose password the
// sender knows can still unpack to more than memory holds; that needs a limit in the crate.
pub(crate) fn check_kdbx(bytes: &[u8]) -> Option<()> {
    let (major, mut rest) = number(bytes.get(10..)?, 2)?;
    if !matches!(major, 3 | 4) {
        return Some(()); // Not read any further by the crate either.
    }
    loop {
        let (id, after) = number(rest, 1)?;
        let (value, after) = block(after, if major == 4 { 4 } else { 2 })?;
        rest = after;
        match (id, major) {
            (0, _) => return Some(()),
            (3, _) | (10, 3) => drop(number(value, 4)?),
            (6, 3) => number(value, 8).filter(|(rounds, _)| *rounds <= KDBX_ROUNDS).map(drop)?,
            (11 | 12, 4) => check_dictionary(value)?,
            _ => {}
        }
    }
}

/// The same for KDBX 4's list of named values, which holds the key derivation settings.
fn check_dictionary(bytes: &[u8]) -> Option<()> {
    let mut rest = bytes.get(2..)?;
    let (mut memory, mut passes) = (0, 0);
    // As the crate reads it: fewer bytes cannot be another entry.
    while rest.len() > 9 {
        let (kind, after) = number(rest, 1)?;
        let (key, after) = block(after, 4)?;
        let (value, after) = block(after, 4)?;
        rest = after;
        let size = match kind {
            0x04 | 0x0c => 4,
            0x05 | 0x0d => 8,
            _ => continue,
        };
        let (n, _) = number(value, size)?;
        match key {
            b"M" => memory = n,
            b"I" => passes = n,
            b"P" if n > KDBX_LANES => return None,
            b"R" if n > KDBX_ROUNDS => return None,
            _ => {}
        }
    }
    (memory <= KDBX_MEMORY && passes <= KDBX_PASSES && memory.saturating_mul(passes) <= KDBX_WORK).then_some(())
}

fn kdbx(bytes: &[u8], options: &Options) -> Result<Parsed> {
    let mut key = keepass::DatabaseKey::new();
    if let Some(password) = options.password.filter(|p| !p.is_empty()) {
        key = key.with_password(password);
    }
    if let Some(mut keyfile) = options.keyfile {
        key = key.with_keyfile(&mut keyfile)?;
    }
    if options.password.is_none_or(str::is_empty) && options.keyfile.is_none() {
        return Err(Error::invalid("enter the password of the KeePass database"));
    }
    check_kdbx(bytes).ok_or_else(|| {
        Error::invalid("the KeePass database could not be opened: it is damaged, or asks for more memory or time than Simple Vault allows")
    })?;
    let db = keepass::Database::open(&mut Cursor::new(bytes), key).map_err(|e| match e {
        keepass::db::DatabaseOpenError::Key(_) => Error::Crypto(simple_vault_crypto::Error::Auth),
        _ => Error::invalid("the KeePass database could not be opened (wrong password, or an unsupported or damaged file)"),
    })?;

    let bin = db.meta.recyclebin_uuid;
    let mut drafts = Vec::new();
    // Ids on the stack: a child's handle borrows from its parent's.
    let mut stack = vec![(db.root().id(), String::new(), false)];
    while let Some((id, path, trashed)) = stack.pop() {
        let Some(group) = db.group(id) else { continue };
        for child in group.groups() {
            let child_path = if path.is_empty() { child.name.clone() } else { format!("{path}/{}", child.name) };
            let child_trashed = trashed || Some(child.id().uuid()) == bin;
            stack.push((child.id(), child_path, child_trashed));
        }
        for entry in group.entries() {
            let mut d = draft(ItemKind::Login);
            let value = |k: &str| entry.get(k).unwrap_or("");
            d.add("Username", FieldKind::Text, value("UserName"));
            d.add("Password", FieldKind::Secret, value("Password"));
            d.add("Website", FieldKind::Url, value("URL"));
            let totp = ["otp", "TOTP Seed", "TimeOtp-Secret-Base32"].iter().map(|k| value(k)).find(|v| !v.is_empty());
            d.add("One-time code", FieldKind::Totp, totp.unwrap_or(""));
            let mut custom: Vec<&String> = entry.fields.keys().collect();
            custom.sort();
            for name in custom {
                if ["Title", "UserName", "Password", "URL", "Notes", "otp", "TOTP Seed", "TimeOtp-Secret-Base32"].contains(&name.as_str()) {
                    continue;
                }
                let stored = &entry.fields[name];
                let text = stored.get();
                let kind = match (stored.is_protected(), text.contains('\n')) {
                    (true, true) => FieldKind::SecretText,
                    (true, false) => FieldKind::Secret,
                    (false, true) => FieldKind::Multiline,
                    (false, false) => FieldKind::Text,
                };
                d.add(name, kind, text);
            }
            d.note(value("Notes"));
            if d.item.fields.is_empty() {
                d.item.kind = ItemKind::Note;
            }
            if let Some(t) = entry.times.creation.map(|t| t.and_utc().timestamp_millis()) {
                d.item.meta.created = t;
            }
            if let Some(t) = entry.times.last_modification.map(|t| t.and_utc().timestamp_millis()) {
                d.item.meta.modified = t;
                d.item.password_changed = t;
            }
            if entry.times.expires == Some(true) {
                d.item.expires = Some(entry.times.expiry.and_utc().timestamp_millis());
            }
            if let Some(history) = &entry.history {
                let mut last = value("Password").to_string();
                for old in history.get_entries() {
                    let password = old.get("Password").unwrap_or("");
                    if !password.is_empty() && password != last {
                        last = password.to_string();
                        d.item.history.push(Previous {
                            field: "Password".into(),
                            value: Zeroizing::new(password.to_string()),
                            replaced: old.times.last_modification.map_or_else(now, |t| t.and_utc().timestamp_millis()),
                        });
                    }
                }
            }
            for (name, attachment) in entry.attachments_named() {
                d.files.push((name.to_string(), Zeroizing::new(attachment.data.get().clone())));
            }
            d.item.category = path.clone();
            d.item.meta.tags = entry.tags.clone();
            d.item.meta.trashed = trashed.then(now);
            d.titled(value("Title"));
            drafts.push(d);
        }
    }
    Ok(Parsed { format: "KeePass database", drafts, columns: Vec::new(), warnings: Vec::new() })
}

// ---------- our own export ----------

fn simple_vault(source: &str) -> Result<Parsed> {
    let export: crate::export::Export = serde_json::from_str(source)?;
    if export.simple_vault_export > crate::export::VERSION {
        return Err(Error::invalid("that export was written by a newer version of Simple Vault"));
    }
    let mut drafts = Vec::new();
    for record in export.items {
        let mut d = draft(record.kind);
        d.item.title = record.title;
        d.item.fields = record.fields;
        d.item.notes = record.notes;
        d.item.category = record.category;
        d.item.meta.tags = record.tags;
        d.item.meta.favorite = record.favorite;
        d.item.meta.created = record.created;
        d.item.meta.modified = record.modified;
        d.item.expires = record.expires;
        d.item.rotate_days = record.rotate_days;
        d.item.password_changed = record.password_changed;
        d.item.history = record.history;
        for file in record.attachments {
            let data = BASE64.decode(file.data.as_bytes()).map_err(|_| Error::invalid("an attachment in that export is damaged"))?;
            d.files.push((file.name, Zeroizing::new(data)));
        }
        drafts.push(d);
    }
    Ok(Parsed { format: "Simple Vault export", drafts, columns: Vec::new(), warnings: Vec::new() })
}

// ---------- preview and apply ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Match {
    New,
    /// The vault already holds exactly this record.
    Identical,
    /// Same name, username and site, but something differs.
    Differs,
}

pub(crate) fn identity(item: &Item) -> (String, String, String) {
    (item.title.to_lowercase(), item.username().to_lowercase(), host(item.url()))
}

pub(crate) fn content(item: &Item) -> (Vec<(String, String)>, String) {
    let mut fields: Vec<(String, String)> =
        item.fields.iter().map(|f| (f.name.to_lowercase(), f.value.to_string())).filter(|f| !f.1.is_empty()).collect();
    fields.sort();
    (fields, item.notes.trim().to_string())
}

/// How each draft relates to what the vault (or an earlier row of the same file) already has.
pub fn matches(vault: &Vault, drafts: &[Draft]) -> Vec<(Match, Option<Uuid>)> {
    let mut known: BTreeMap<_, Vec<&Item>> = BTreeMap::new();
    for item in vault.catalog.items.values().filter(|i| i.meta.trashed.is_none()) {
        known.entry(identity(item)).or_default().push(item);
    }
    let mut out = Vec::new();
    for d in drafts {
        let same = known.entry(identity(&d.item)).or_default();
        out.push(if let Some(item) = same.iter().find(|i| content(i) == content(&d.item)) {
            (Match::Identical, Some(item.meta.id))
        } else if let Some(item) = same.first() {
            (Match::Differs, Some(item.meta.id))
        } else {
            (Match::New, None)
        });
        same.push(&d.item);
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Duplicates {
    /// Leave out records the vault already has exactly; add the rest.
    #[default]
    Skip,
    /// Update matching records; replaced passwords go to their history.
    Update,
    KeepAll,
}

#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub added: usize,
    pub updated: usize,
    pub skipped: usize,
    pub attachments: usize,
    pub warnings: Vec<String>,
}

/// Adds the drafts to the vault in a single save. `leave_out` holds positions the user unticked.
pub fn apply(vault: &mut Vault, parsed: Parsed, duplicates: Duplicates, leave_out: &HashSet<usize>) -> Result<Report> {
    let found = matches(vault, &parsed.drafts);
    let mut report = Report { warnings: parsed.warnings, ..Default::default() };
    // Rows of this file that were stored, so a later duplicate row can update the right record.
    let mut stored: BTreeMap<Uuid, Uuid> = BTreeMap::new();
    for (index, (mut d, (matched, existing))) in parsed.drafts.into_iter().zip(found).enumerate() {
        if leave_out.contains(&index) || (matched == Match::Identical && duplicates != Duplicates::KeepAll) {
            report.skipped += 1;
            continue;
        }
        if d.item.notes.len() > MAX_NOTES {
            let notes = std::mem::take(&mut d.item.notes);
            d.files.push(("notes.txt".into(), Zeroizing::new(notes.as_bytes().to_vec())));
            report.warnings.push(format!("{}: very long notes were saved as an attachment", d.item.title));
        }
        d.item.meta.tags = crate::items::clean_tags(&d.item.meta.tags);
        let draft_id = d.item.meta.id;
        let target = existing.map(|id| stored.get(&id).copied().unwrap_or(id));
        let mut attachments = Vec::new();
        for (name, data) in d.files {
            let version = vault.write_object(data.as_slice(), &mut no_progress())?;
            attachments.push(crate::model::Attachment { id: Uuid::new_v4(), name, version });
        }
        report.attachments += attachments.len();

        match target.filter(|_| duplicates == Duplicates::Update).and_then(|id| vault.catalog.items.get_mut(&id)) {
            Some(item) => {
                merge(item, d.item);
                item.attachments.append(&mut attachments);
                stored.insert(draft_id, item.meta.id);
                report.updated += 1;
            }
            None => {
                d.item.attachments = attachments;
                stored.insert(draft_id, draft_id);
                vault.catalog.items.insert(draft_id, d.item);
                report.added += 1;
            }
        }
    }
    vault.log("import", &format!("{} records added, {} updated", report.added, report.updated));
    vault.save()?;
    Ok(report)
}

/// Takes the imported values; nothing the old record alone had is removed.
fn merge(item: &mut Item, new: Item) {
    for field in new.fields {
        match item.fields.iter_mut().find(|f| f.name.eq_ignore_ascii_case(&field.name)) {
            Some(old) if old.value != field.value => {
                if old.kind.is_secret() && !old.value.is_empty() {
                    item.history.insert(0, Previous { field: old.name.clone(), value: old.value.clone(), replaced: now() });
                } else if !old.value.is_empty() {
                    if !item.notes.is_empty() {
                        item.notes.push('\n');
                    }
                    item.notes.push_str(&format!("Previous {}: {}", old.name, old.value.as_str()));
                }
                if old.name.eq_ignore_ascii_case("password") {
                    item.password_changed = now();
                }
                old.value = field.value;
            }
            Some(_) => {}
            None => item.fields.push(field),
        }
    }
    if !new.notes.is_empty() && !item.notes.contains(new.notes.trim()) {
        if !item.notes.is_empty() {
            item.notes.push_str("\n\n");
        }
        item.notes.push_str(&new.notes);
    }
    let mut tags = std::mem::take(&mut item.meta.tags);
    tags.extend(new.meta.tags);
    item.meta.tags = crate::items::clean_tags(&tags);
    item.meta.favorite |= new.meta.favorite;
    item.meta.touch();
}
