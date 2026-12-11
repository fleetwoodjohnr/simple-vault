//! Exports records. KeePass and the Simple Vault package are encrypted; JSON and CSV are plain
//! text and the interface warns before writing them.

use std::path::Path;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::model::{Field, FieldKind, Item, ItemKind, Previous};
use crate::vault::{Vault, no_progress};
use crate::{Error, Result, Uuid, import, items, now, package};

pub const VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
pub(crate) struct Export {
    pub simple_vault_export: u32,
    pub items: Vec<Record>,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub(crate) struct Record {
    pub kind: ItemKind,
    pub title: String,
    pub fields: Vec<Field>,
    pub notes: Zeroizing<String>,
    pub category: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub created: i64,
    pub modified: i64,
    pub expires: Option<i64>,
    pub rotate_days: u32,
    pub password_changed: i64,
    pub history: Vec<Previous>,
    pub attachments: Vec<File>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct File {
    pub name: String,
    /// Base64.
    pub data: Zeroizing<String>,
}

/// The chosen records, or every record outside the trash.
fn selected<'a>(vault: &'a Vault, ids: Option<&[Uuid]>) -> Result<Vec<&'a Item>> {
    let mut out: Vec<&Item> = match ids {
        Some(ids) => ids.iter().map(|id| items::get(vault, id)).collect::<Result<_>>()?,
        None => vault.catalog.items.values().filter(|i| i.meta.trashed.is_none()).collect(),
    };
    if out.is_empty() {
        return Err(Error::invalid("there are no records to export"));
    }
    out.sort_by_key(|i| (i.category.to_lowercase(), i.title.to_lowercase()));
    Ok(out)
}

fn attachment_bytes(vault: &Vault, item: &Item, index: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(Vec::new());
    vault.read_object(&item.attachments[index].version, &mut *data, &mut no_progress())?;
    Ok(data)
}

pub fn json(vault: &Vault, ids: Option<&[Uuid]>) -> Result<Zeroizing<Vec<u8>>> {
    let mut records = Vec::new();
    for item in selected(vault, ids)? {
        let mut attachments = Vec::new();
        for (index, a) in item.attachments.iter().enumerate() {
            attachments
                .push(File { name: a.name.clone(), data: Zeroizing::new(BASE64.encode(attachment_bytes(vault, item, index)?.as_slice())) });
        }
        records.push(Record {
            kind: item.kind,
            title: item.title.clone(),
            fields: item.fields.clone(),
            notes: item.notes.clone(),
            category: item.category.clone(),
            tags: item.meta.tags.clone(),
            favorite: item.meta.favorite,
            created: item.meta.created,
            modified: item.meta.modified,
            expires: item.expires,
            rotate_days: item.rotate_days,
            password_changed: item.password_changed,
            history: item.history.clone(),
            attachments,
        });
    }
    Ok(Zeroizing::new(serde_json::to_vec_pretty(&Export { simple_vault_export: VERSION, items: records })?))
}

/// One column per field name. CSV has no room for attachments or history; the interface says so.
pub fn csv(vault: &Vault, ids: Option<&[Uuid]>) -> Result<Zeroizing<Vec<u8>>> {
    const STANDARD: [(&str, &str); 4] = [("username", "Username"), ("password", "Password"), ("url", "Website"), ("totp", "One-time code")];
    let failed = |_| Error::invalid("the CSV file could not be written");
    let records = selected(vault, ids)?;
    let mut extra: Vec<&str> = Vec::new();
    for field in records.iter().flat_map(|i| &i.fields) {
        let name = field.name.as_str();
        if !STANDARD.iter().any(|(_, f)| f.eq_ignore_ascii_case(name)) && !extra.iter().any(|e| e.eq_ignore_ascii_case(name)) {
            extra.push(name);
        }
    }
    // A custom field must not be read back as the name, notes and so on.
    let headings =
        extra.iter().map(|n| if import::target_for(n) == import::Target::Field { n.to_string() } else { format!("{n} (field)") });
    let mut header: Vec<String> =
        ["type", "name", "username", "password", "url", "totp", "notes", "folder", "tags", "favorite"].map(String::from).to_vec();
    header.extend(headings);

    let mut writer = ::csv::Writer::from_writer(Vec::new());
    writer.write_record(&header).map_err(failed)?;
    for item in records {
        let value = |name: &str| item.field(name).map_or("", |f| f.value.as_str());
        let tags = item.meta.tags.join(",");
        let mut row = vec![if item.kind == ItemKind::Note { "note" } else { "login" }, item.title.as_str()];
        row.extend(STANDARD.iter().map(|(_, name)| value(name)));
        row.extend([item.notes.as_str(), &item.category, &tags, if item.meta.favorite { "1" } else { "" }]);
        row.extend(extra.iter().map(|name| value(name)));
        writer.write_record(&row).map_err(failed)?;
    }
    writer.into_inner().map(Zeroizing::new).map_err(|_| Error::invalid("the CSV file could not be written"))
}

/// A KeePass (KDBX 4) database that KeePass, KeePassXC and others can open.
pub fn kdbx(vault: &Vault, ids: Option<&[Uuid]>, password: &str) -> Result<Vec<u8>> {
    use keepass::db::Value;
    if password.chars().count() < 8 {
        return Err(Error::invalid("use at least 8 characters for the exported database"));
    }
    let mut db = keepass::Database::new();
    // The library's default memory cost is small.
    if let keepass::config::KdfConfig::Argon2 { iterations, memory, .. } = &mut db.config.kdf_config {
        *iterations = 8;
        *memory = 64 << 20;
    }
    let mut groups: std::collections::HashMap<String, keepass::db::GroupId> = Default::default();
    for item in selected(vault, ids)? {
        let mut parent = db.root().id();
        let mut path = String::new();
        for name in item.category.split('/').filter(|n| !n.is_empty()) {
            path = format!("{path}/{name}");
            parent = match groups.get(&path) {
                Some(id) => *id,
                None => {
                    let mut group = db.group_mut(parent).ok_or(Error::NotFound("the group"))?;
                    let mut child = group.add_group();
                    child.name = name.to_string();
                    let id = child.id();
                    groups.insert(path.clone(), id);
                    id
                }
            };
        }
        let mut group = db.group_mut(parent).ok_or(Error::NotFound("the group"))?;
        let mut entry = group.add_entry();
        entry.set_unprotected("Title", item.title.as_str());
        entry.set_unprotected("Notes", item.notes.as_str());
        for field in &item.fields {
            let name = match field.name.as_str() {
                n if n.eq_ignore_ascii_case("username") => "UserName",
                n if n.eq_ignore_ascii_case("password") => "Password",
                n if n.eq_ignore_ascii_case("website") => "URL",
                n if n.eq_ignore_ascii_case("one-time code") && field.kind == FieldKind::Totp => "otp",
                // Do not let a custom field overwrite the title or notes.
                "Title" => "Title (field)",
                "Notes" => "Notes (field)",
                n => n,
            };
            let value = field.value.to_string();
            entry.set(name, if field.kind.is_secret() { Value::protected(value) } else { Value::unprotected(value) });
        }
        entry.tags = item.meta.tags.clone();
        for (index, a) in item.attachments.iter().enumerate() {
            entry.add_attachment(a.name.clone(), Value::protected(attachment_bytes(vault, item, index)?.to_vec()));
        }
    }
    let mut out = Vec::new();
    db.save(&mut out, keepass::DatabaseKey::new().with_password(password))
        .map_err(|_| Error::invalid("the KeePass database could not be written"))?;
    Ok(out)
}

/// The JSON export inside an encrypted `.svfile` package: nothing is lost and nothing is readable
/// without the password.
pub fn package(vault: &Vault, ids: Option<&[Uuid]>, output: &Path, options: &package::Options) -> Result<()> {
    let data = json(vault, ids)?;
    let source = package::Source {
        path: "records.json".into(),
        mtime: now(),
        mode: 0,
        open: Some(Box::new(|| Ok(Box::new(data.as_slice()) as Box<dyn std::io::Read>))),
    };
    package::create(output, &[source], options, &mut no_progress())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import::{Duplicates, Match, Options};
    use crate::items::{FieldInput, ItemInput, reveal};
    use std::collections::HashSet;

    fn new_vault(dir: &Path) -> Vault {
        let options = crate::vault::CreateOptions {
            cipher: simple_vault_crypto::Cipher::XChaCha20Poly1305,
            kdf: simple_vault_crypto::Kdf::Argon2id { m_kib: 19_456, t: 2, p: 1 },
            keyfile: None,
            recovery: false,
        };
        Vault::create(dir, b"pw", &options, "aaaaaaaa").unwrap().0
    }

    fn read(vault: &mut Vault, bytes: &[u8], password: Option<&str>) -> import::Report {
        let parsed = import::parse(bytes, &Options { password, ..Default::default() }).unwrap();
        import::apply(vault, parsed, Duplicates::Skip, &HashSet::new()).unwrap()
    }

    fn find<'a>(vault: &'a Vault, title: &str) -> &'a Item {
        vault.catalog.items.values().find(|i| i.title == title).unwrap_or_else(|| panic!("{title} is missing"))
    }

    fn sample(vault: &mut Vault) -> Uuid {
        let field = |name: &str, kind, value: &str| FieldInput {
            name: name.into(),
            kind,
            value: Some(Zeroizing::new(value.into())),
            previous: None,
        };
        let input = ItemInput {
            id: None,
            kind: ItemKind::Login,
            title: "Example".into(),
            fields: vec![
                field("Username", FieldKind::Text, "sam"),
                field("Password", FieldKind::Secret, "s3cret, \"quoted\""),
                field("Website", FieldKind::Url, "https://example.com/login"),
                field("PIN", FieldKind::Secret, "1234"),
            ],
            notes: Zeroizing::new("two\nlines".into()),
            category: "Work/Servers".into(),
            tags: vec!["a".into()],
            favorite: true,
            expires: None,
            rotate_days: 0,
        };
        let id = items::save(vault, input).unwrap();
        items::attach(vault, &id, "key.pem", &b"attached"[..], &mut no_progress()).unwrap();
        id
    }

    #[test]
    fn every_export_comes_back() {
        let tmp = tempfile::tempdir().unwrap();
        let mut source = new_vault(&tmp.path().join("source"));
        sample(&mut source);

        let exports: [(&str, Vec<u8>, Option<&str>, bool); 3] = [
            ("json", json(&source, None).unwrap().to_vec(), None, true),
            ("csv", csv(&source, None).unwrap().to_vec(), None, false),
            ("kdbx", kdbx(&source, None, "export-password").unwrap(), Some("export-password"), true),
        ];
        for (name, bytes, password, attachments) in exports {
            let mut v = new_vault(&tmp.path().join(name));
            assert_eq!(read(&mut v, &bytes, password).added, 1, "{name}");
            let item = find(&v, "Example");
            assert_eq!(item.password(), Some("s3cret, \"quoted\""), "{name}");
            assert_eq!((item.username(), item.url()), ("sam", "https://example.com/login"), "{name}");
            assert_eq!(item.value("PIN"), "1234", "{name}");
            assert!(item.field("PIN").unwrap().kind.is_secret(), "{name}");
            assert_eq!((item.notes.as_str(), item.category.as_str()), ("two\nlines", "Work/Servers"), "{name}");
            assert_eq!(item.attachments.len(), usize::from(attachments), "{name}");
            // Importing the same file again adds nothing.
            let again = read(&mut v, &bytes, password);
            assert_eq!((again.added, again.skipped), (0, 1), "{name}");
        }

        let wrong =
            import::parse(&kdbx(&source, None, "export-password").unwrap(), &Options { password: Some("nope"), ..Default::default() });
        assert_eq!(wrong.err().unwrap().code(), "auth");
    }

    #[test]
    fn other_managers_keep_every_column() {
        let tmp = tempfile::tempdir().unwrap();
        let mut v = new_vault(tmp.path());

        let lastpass = "url,username,password,totp,extra,name,grouping,fav\nhttps://a.test,u,p,JBSWY3DPEHPK3PXP,n,Site A,Web,1\nhttp://sn,,,,secret text,My note,,0\n";
        assert_eq!(read(&mut v, lastpass.as_bytes(), None).added, 2);
        let site = find(&v, "Site A");
        assert!(site.meta.favorite && site.value("One-time code") == "JBSWY3DPEHPK3PXP" && site.notes.as_str() == "n");
        assert_eq!(find(&v, "My note").kind, ItemKind::Note);

        let odd = "\u{feff}Title,Username,Password,Security Question,guid\nB,u,p,blue,123\n";
        let report = read(&mut v, odd.as_bytes(), None);
        assert_eq!(report.warnings, ["Columns not imported: guid"]);
        assert_eq!(find(&v, "B").value("Security Question"), "blue");

        let bitwarden = r#"{"encrypted":false,"folders":[{"id":"f","name":"Cards"}],"items":[{"type":3,"name":"Visa","folderId":"f",
            "card":{"cardholderName":"S","number":"4111","expMonth":"1","expYear":"2030","code":"999"},
            "fields":[{"name":"bank","value":"X","type":0},{"name":"bank","value":"Y","type":1}]}]}"#;
        read(&mut v, bitwarden.as_bytes(), None);
        let card = find(&v, "Visa");
        assert_eq!((card.kind, card.category.as_str(), card.value("Expiry")), (ItemKind::Card, "Cards", "1/2030"));
        assert_eq!((card.value("bank"), card.value("bank 2")), ("X", "Y"));

        assert!(import::parse(br#"{"encrypted":true,"items":[]}"#, &Options::default()).is_err());
        assert!(import::parse(b"a,b\n1,2\n", &Options::default()).is_err());
        assert!(import::parse(b"name,password\nonly-one-column\n", &Options::default()).is_err());
    }

    #[test]
    fn one_pux_reads_fields_and_files() {
        use std::io::Write;
        let data = r#"{"accounts":[{"vaults":[{"attrs":{"name":"Personal"},"items":[{"categoryUuid":"001","favIndex":1,
            "overview":{"title":"Mail","url":"https://mail.test","tags":["x"]},
            "details":{"loginFields":[{"designation":"username","value":"me"},{"designation":"password","value":"pw"}],
              "notesPlain":"hi","sections":[{"fields":[{"title":"born","value":{"date":0}},{"title":"api","value":{"concealed":"k"}},
              {"title":"scan","value":{"file":{"documentId":"d1","fileName":"scan.txt"}}}]}]}}]}]}]}"#;
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default();
        zip.start_file("export.data", options).unwrap();
        zip.write_all(data.as_bytes()).unwrap();
        zip.start_file("files/d1___scan.txt", options).unwrap();
        zip.write_all(b"scanned").unwrap();
        let bytes = zip.finish().unwrap().into_inner();

        let tmp = tempfile::tempdir().unwrap();
        let mut v = new_vault(tmp.path());
        let report = read(&mut v, &bytes, None);
        assert_eq!((report.added, report.attachments), (1, 1));
        let item = find(&v, "Mail");
        assert_eq!((item.password(), item.value("born"), item.value("api")), (Some("pw"), "1970-01-01", "k"));
        assert_eq!(item.category, "Personal");
    }

    #[test]
    fn updating_keeps_the_replaced_password() {
        let tmp = tempfile::tempdir().unwrap();
        let mut v = new_vault(tmp.path());
        let id = sample(&mut v);
        let csv = "name,username,password,url\nExample,sam,newer,https://example.com\n";
        let parsed = import::parse(csv.as_bytes(), &Options::default()).unwrap();
        assert_eq!(import::matches(&v, &parsed.drafts)[0], (Match::Differs, Some(id)));
        let report = import::apply(&mut v, parsed, Duplicates::Update, &HashSet::new()).unwrap();
        assert_eq!((report.updated, report.added), (1, 0));
        assert_eq!(reveal(&v, &id, 1).unwrap().as_str(), "newer");
        assert_eq!(v.catalog.items[&id].history[0].value.as_str(), "s3cret, \"quoted\"");
    }

    #[test]
    fn dates() {
        assert_eq!(import::date(0), "1970-01-01");
        assert_eq!(import::date(1_791_936_000), "2026-10-14");
        assert_eq!(import::date(-1), "1969-12-31");
        assert_eq!(import::date(951_782_400), "2000-02-29");
    }
}
