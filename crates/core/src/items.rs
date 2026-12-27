//! Password-manager records: create, edit with history, trash, search and attachments.

use std::io::{Read, Write};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::model::{Attachment, Field, FieldKind, Item, ItemKind, Meta, Previous};
use crate::vault::{Progress, Vault};
use crate::{Error, Result, now};

const HISTORY_KEPT: usize = 20;
const MAX_TEXT: usize = 1 << 20;
const DAY_MS: i64 = 86_400_000;

#[derive(Debug, Default, Deserialize)]
pub struct FieldInput {
    pub name: String,
    #[serde(default)]
    pub kind: FieldKind,
    /// `None` keeps the stored value of the field called `previous` (or `name`).
    pub value: Option<Zeroizing<String>>,
    #[serde(default)]
    pub previous: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct ItemInput {
    pub id: Option<Uuid>,
    pub kind: ItemKind,
    pub title: String,
    pub fields: Vec<FieldInput>,
    pub notes: Zeroizing<String>,
    pub category: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub expires: Option<i64>,
    pub rotate_days: u32,
}

/// What a list shows. No secret values.
#[derive(Debug, Serialize)]
pub struct Summary {
    pub id: Uuid,
    pub kind: ItemKind,
    pub title: String,
    pub subtitle: String,
    pub url: String,
    pub tags: Vec<String>,
    pub category: String,
    pub favorite: bool,
    pub created: i64,
    pub modified: i64,
    pub accessed: i64,
    pub expires: Option<i64>,
    pub trashed: Option<i64>,
    pub totp: bool,
    pub password: bool,
    pub attachments: usize,
}

#[derive(Debug, Serialize)]
pub struct DetailField {
    pub name: String,
    pub kind: FieldKind,
    /// `None` for a secret: ask for it with [`reveal`].
    pub value: Option<String>,
    pub empty: bool,
}

#[derive(Debug, Serialize)]
pub struct AttachmentInfo {
    pub id: Uuid,
    pub name: String,
    pub size: u64,
}

#[derive(Debug, Serialize)]
pub struct Detail {
    #[serde(flatten)]
    pub summary: Summary,
    pub fields: Vec<DetailField>,
    pub notes: String,
    pub rotate_days: u32,
    pub password_changed: i64,
    pub files: Vec<AttachmentInfo>,
    /// Field name and when its old value was replaced.
    pub history: Vec<(String, i64)>,
}

pub fn summary(item: &Item) -> Summary {
    Summary {
        id: item.meta.id,
        kind: item.kind,
        title: item.title.clone(),
        subtitle: item.username().to_string(),
        url: item.url().to_string(),
        tags: item.meta.tags.clone(),
        category: item.category.clone(),
        favorite: item.meta.favorite,
        created: item.meta.created,
        modified: item.meta.modified,
        accessed: item.accessed,
        expires: item.expires,
        trashed: item.meta.trashed,
        totp: item.first_of(FieldKind::Totp).is_some(),
        password: item.password().is_some(),
        attachments: item.attachments.len(),
    }
}

fn get_mut<'a>(vault: &'a mut Vault, id: &Uuid) -> Result<&'a mut Item> {
    vault.catalog.items.get_mut(id).ok_or(Error::NotFound("the record"))
}

pub fn get<'a>(vault: &'a Vault, id: &Uuid) -> Result<&'a Item> {
    vault.catalog.items.get(id).ok_or(Error::NotFound("the record"))
}

pub fn list(vault: &Vault) -> Vec<Summary> {
    vault.catalog.items.values().map(summary).collect()
}

/// A record for display, secrets withheld. Remembers that it was opened.
pub fn detail(vault: &mut Vault, id: &Uuid) -> Result<Detail> {
    let item = get_mut(vault, id)?;
    item.accessed = now(); // persisted with the next save
    Ok(Detail {
        summary: summary(item),
        fields: item
            .fields
            .iter()
            .map(|f| DetailField {
                name: f.name.clone(),
                kind: f.kind,
                value: (!f.kind.is_secret()).then(|| f.value.to_string()),
                empty: f.value.is_empty(),
            })
            .collect(),
        notes: item.notes.to_string(),
        rotate_days: item.rotate_days,
        password_changed: item.password_changed,
        files: item.attachments.iter().map(|a| AttachmentInfo { id: a.id, name: a.name.clone(), size: a.version.size }).collect(),
        history: item.history.iter().map(|h| (h.field.clone(), h.replaced)).collect(),
    })
}

/// One field's value, by position.
pub fn reveal(vault: &Vault, id: &Uuid, field: usize) -> Result<Zeroizing<String>> {
    get(vault, id)?.fields.get(field).map(|f| f.value.clone()).ok_or(Error::NotFound("the field"))
}

pub fn reveal_history(vault: &Vault, id: &Uuid, index: usize) -> Result<Zeroizing<String>> {
    get(vault, id)?.history.get(index).map(|h| h.value.clone()).ok_or(Error::NotFound("the old value"))
}

pub fn clean_tags(tags: &[String]) -> Vec<String> {
    let mut out: Vec<String> = tags.iter().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect();
    out.sort_by_key(|t| t.to_lowercase());
    out.dedup_by_key(|t| t.to_lowercase());
    out
}

/// Creates or updates a record and saves the vault.
pub fn save(vault: &mut Vault, input: ItemInput) -> Result<Uuid> {
    let title = input.title.trim();
    if title.is_empty() {
        return Err(Error::invalid("give the record a name"));
    }
    let size: usize = input.notes.len() + input.fields.iter().map(|f| f.value.as_ref().map_or(0, |v| v.len())).sum::<usize>();
    if size > MAX_TEXT {
        return Err(Error::invalid("a record holds at most 1 MiB of text; attach larger content as a file"));
    }
    let old = match input.id {
        Some(id) => Some(get(vault, &id)?.clone()),
        None => None,
    };
    // The value was withheld, so whoever edits has not been asked for the password: as visible text
    // it would be shown without.
    let hidden = |name: &str| old.as_ref().and_then(|o| o.field(name)).is_some_and(|o| o.kind.is_secret() && !o.value.is_empty());
    if vault.catalog.settings.reauth_reveal
        && let Some(f) =
            input.fields.iter().find(|f| f.value.is_none() && !f.kind.is_secret() && hidden(f.previous.as_deref().unwrap_or(&f.name)))
    {
        return Err(Error::invalid(format!("show “{}” before changing it to a type that is not hidden", f.name)));
    }
    let mut item = old.clone().unwrap_or_else(|| Item { meta: Meta::new(), password_changed: now(), ..Default::default() });

    item.fields = input
        .fields
        .into_iter()
        .filter(|f| !f.name.trim().is_empty())
        .map(|f| {
            let stored = f.previous.as_deref().unwrap_or(&f.name);
            let value = f.value.unwrap_or_else(|| old.as_ref().and_then(|o| o.field(stored)).map(|o| o.value.clone()).unwrap_or_default());
            Field { name: f.name.trim().to_string(), kind: f.kind, value }
        })
        .collect();

    if let Some(old) = &old {
        for before in old.fields.iter().filter(|f| f.kind.is_secret() && !f.value.is_empty()) {
            if item.field(&before.name).is_none_or(|after| after.value != before.value) {
                item.history.insert(0, Previous { field: before.name.clone(), value: before.value.clone(), replaced: now() });
                if before.name.eq_ignore_ascii_case("password") {
                    item.password_changed = now();
                }
            }
        }
        item.history.truncate(HISTORY_KEPT);
        item.meta.touch();
    }

    item.kind = input.kind;
    item.title = title.to_string();
    item.notes = input.notes;
    item.category = input.category.trim().to_string();
    item.meta.tags = clean_tags(&input.tags);
    item.meta.favorite = input.favorite;
    item.expires = input.expires;
    item.rotate_days = input.rotate_days;

    let id = item.meta.id;
    vault.catalog.items.insert(id, item);
    vault.save()?;
    Ok(id)
}

/// Applies the same change to several records.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct BulkEdit {
    pub favorite: Option<bool>,
    pub category: Option<String>,
    pub add_tags: Vec<String>,
    pub remove_tags: Vec<String>,
}

pub fn bulk_edit(vault: &mut Vault, ids: &[Uuid], edit: &BulkEdit) -> Result<()> {
    for id in ids {
        let item = get_mut(vault, id)?;
        if let Some(f) = edit.favorite {
            item.meta.favorite = f;
        }
        if let Some(c) = &edit.category {
            item.category = c.trim().to_string();
        }
        item.meta.tags.retain(|t| !edit.remove_tags.iter().any(|r| r.eq_ignore_ascii_case(t)));
        item.meta.tags.extend(edit.add_tags.iter().cloned());
        item.meta.tags = clean_tags(&item.meta.tags);
        item.meta.touch();
    }
    vault.save()
}

pub fn duplicate(vault: &mut Vault, id: &Uuid) -> Result<Uuid> {
    let mut copy = get(vault, id)?.clone();
    copy.meta = Meta { favorite: copy.meta.favorite, tags: copy.meta.tags.clone(), ..Meta::new() };
    copy.title.push_str(" (copy)");
    copy.history.clear();
    let new_id = copy.meta.id;
    vault.catalog.items.insert(new_id, copy);
    vault.save()?;
    Ok(new_id)
}

pub fn set_trashed(vault: &mut Vault, ids: &[Uuid], trashed: bool) -> Result<()> {
    for id in ids {
        let item = get_mut(vault, id)?;
        item.meta.trashed = trashed.then(now);
        item.meta.touch();
    }
    vault.save()
}

/// Deletes for good, including attachments.
pub fn purge(vault: &mut Vault, ids: &[Uuid]) -> Result<()> {
    let mut objects = Vec::new();
    for id in ids {
        if let Some(item) = vault.catalog.items.remove(id) {
            objects.extend(item.attachments.iter().map(|a| a.version.object));
            vault.catalog.tombstones.insert(*id, now());
        }
    }
    vault.save()?;
    vault.delete_unreferenced(objects);
    Ok(())
}

/// Removes records trashed longer ago than the vault's retention. Returns how many.
pub fn expire_trash(vault: &mut Vault) -> Result<usize> {
    let days = i64::from(vault.catalog.settings.trash_days);
    if days == 0 {
        return Ok(0);
    }
    let cutoff = now() - days * DAY_MS;
    let ids: Vec<Uuid> = vault.catalog.items.values().filter(|i| i.meta.trashed.is_some_and(|t| t < cutoff)).map(|i| i.meta.id).collect();
    if !ids.is_empty() {
        purge(vault, &ids)?;
    }
    Ok(ids.len())
}

// ---------- attachments ----------

pub fn attach(vault: &mut Vault, id: &Uuid, name: &str, source: impl Read, progress: Progress) -> Result<()> {
    get(vault, id)?;
    let version = vault.write_object(source, progress)?;
    let item = get_mut(vault, id)?;
    item.attachments.push(Attachment { id: Uuid::new_v4(), name: name.to_string(), version });
    item.meta.touch();
    vault.save()
}

fn attachment<'a>(vault: &'a Vault, id: &Uuid, attachment: &Uuid) -> Result<&'a Attachment> {
    get(vault, id)?.attachments.iter().find(|a| &a.id == attachment).ok_or(Error::NotFound("the attachment"))
}

pub fn attachment_name(vault: &Vault, id: &Uuid, att: &Uuid) -> Result<String> {
    Ok(attachment(vault, id, att)?.name.clone())
}

pub fn read_attachment(vault: &Vault, id: &Uuid, att: &Uuid, sink: impl Write, progress: Progress) -> Result<()> {
    vault.read_object(&attachment(vault, id, att)?.version, sink, progress)
}

pub fn detach(vault: &mut Vault, id: &Uuid, att: &Uuid) -> Result<()> {
    let object = attachment(vault, id, att)?.version.object;
    let item = get_mut(vault, id)?;
    item.attachments.retain(|a| &a.id != att);
    item.meta.touch();
    vault.save()?;
    vault.delete_unreferenced([object]);
    Ok(())
}

/// Copies a record, with its attachments re-encrypted, into another unlocked vault.
pub fn copy_to(from: &Vault, id: &Uuid, to: &mut Vault, progress: Progress) -> Result<Uuid> {
    let mut item = get(from, id)?.clone();
    item.meta = Meta { favorite: item.meta.favorite, tags: item.meta.tags.clone(), ..Meta::new() };
    for a in &mut item.attachments {
        a.id = Uuid::new_v4();
        a.version = to.write_object(from.open_object(&a.version)?, progress)?;
    }
    let new_id = item.meta.id;
    to.catalog.items.insert(new_id, item);
    to.save()?;
    Ok(new_id)
}

// ---------- search ----------

/// Parsed form of a search box entry: words, plus `type:`, `tag:`, `category:`, `user:`,
/// `url:`, `created:>2026-01-31`, `modified:<2026-01-31`.
#[derive(Debug, Default)]
pub struct Query {
    words: Vec<String>,
    filters: Vec<(String, String)>,
}

impl Query {
    pub fn parse(text: &str) -> Query {
        let mut q = Query::default();
        for token in text.split_whitespace() {
            match token.split_once(':') {
                Some((k, v)) if !v.is_empty() && matches!(k, "type" | "tag" | "category" | "user" | "url" | "created" | "modified") => {
                    q.filters.push((k.into(), v.to_lowercase()))
                }
                _ => q.words.push(token.to_lowercase()),
            }
        }
        q
    }

    /// `texts` are the searchable strings of one entry; `field(name)` its values for a filter.
    pub(crate) fn matches(&self, texts: &[&str], field: impl Fn(&str) -> Vec<String>, created: i64, modified: i64) -> bool {
        let lower: Vec<String> = texts.iter().map(|t| t.to_lowercase()).collect();
        self.words.iter().all(|w| lower.iter().any(|t| t.contains(w)))
            && self.filters.iter().all(|(k, v)| match k.as_str() {
                "created" => date_matches(created, v),
                "modified" => date_matches(modified, v),
                k => field(k).iter().any(|t| t.to_lowercase().contains(v)),
            })
    }
}

/// `>date` after, `<date` before, `date` on that day (UTC).
fn date_matches(at: i64, spec: &str) -> bool {
    let (op, date) = match spec.split_at_checked(1) {
        Some((op @ (">" | "<"), rest)) => (op, rest),
        _ => ("", spec),
    };
    let Some(start) = parse_date(date) else { return false };
    match op {
        ">" => at >= start + DAY_MS,
        "<" => at < start,
        _ => (start..start + DAY_MS).contains(&at),
    }
}

/// `YYYY-MM-DD` to milliseconds (days-from-civil algorithm).
pub fn parse_date(text: &str) -> Option<i64> {
    let mut parts = text.splitn(3, '-').map(|p| p.parse::<i64>().ok());
    let (y, m, d) = (parts.next()??, parts.next()??, parts.next()??);
    if !(1..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * DAY_MS)
}

/// IDs of records matching the query. Secret fields are never searched.
pub fn search(vault: &Vault, text: &str) -> Vec<Uuid> {
    let q = Query::parse(text);
    vault
        .catalog
        .items
        .values()
        .filter(|i| {
            let mut texts: Vec<&str> = vec![&i.title, &i.notes, &i.category, i.kind.label()];
            texts.extend(i.fields.iter().filter(|f| !f.kind.is_secret()).flat_map(|f| [f.name.as_str(), f.value.as_str()]));
            texts.extend(i.meta.tags.iter().map(String::as_str));
            texts.extend(i.attachments.iter().map(|a| a.name.as_str()));
            q.matches(
                &texts,
                |k| match k {
                    "type" => vec![i.kind.label().into()],
                    "tag" => i.meta.tags.clone(),
                    "category" => vec![i.category.clone()],
                    "user" => vec![i.username().into()],
                    "url" => vec![i.url().into()],
                    _ => vec![],
                },
                i.meta.created,
                i.meta.modified,
            )
        })
        .map(|i| i.meta.id)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::no_progress;
    use crate::vault::tests::{open_pw, options};

    fn field(name: &str, kind: FieldKind, value: Option<&str>) -> FieldInput {
        FieldInput { name: name.into(), kind, value: value.map(|v| Zeroizing::new(v.to_string())), previous: None }
    }

    fn login(id: Option<Uuid>, password: Option<&str>) -> ItemInput {
        ItemInput {
            id,
            title: "Example".into(),
            fields: vec![
                field("Username", FieldKind::Text, Some("sam")),
                field("Password", FieldKind::Secret, password),
                field("Website", FieldKind::Url, Some("https://example.com")),
            ],
            tags: vec!["work".into(), " Work ".into(), "".into()],
            ..Default::default()
        }
    }

    #[test]
    fn edit_keeps_untouched_secrets_and_records_history() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut v, _) = Vault::create(tmp.path(), b"pw", &options(), "aaaaaaaa").unwrap();
        let id = save(&mut v, login(None, Some("first"))).unwrap();
        save(&mut v, login(Some(id), None)).unwrap();
        assert_eq!(reveal(&v, &id, 1).unwrap().as_str(), "first");
        assert!(get(&v, &id).unwrap().history.is_empty());
        save(&mut v, login(Some(id), Some("second"))).unwrap();
        drop(v);
        let mut v = open_pw(tmp.path(), "pw").unwrap();
        assert_eq!(reveal(&v, &id, 1).unwrap().as_str(), "second");
        assert_eq!(reveal_history(&v, &id, 0).unwrap().as_str(), "first");
        let d = detail(&mut v, &id).unwrap();
        assert_eq!(d.fields[1].value, None);
        assert_eq!(d.summary.tags, ["work"]);
        let listed = serde_json::to_string(&list(&v)).unwrap();
        assert!(!listed.contains("second") && listed.contains("sam"));
    }

    #[test]
    fn a_withheld_secret_cannot_be_made_visible() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut v, _) = Vault::create(tmp.path(), b"pw", &options(), "aaaaaaaa").unwrap();
        let id = save(&mut v, login(None, Some("first"))).unwrap();
        // What the editor sends after the type is changed without showing the value, as it is or renamed.
        let retyped = |name: &str, value: Option<&str>| {
            let mut input = login(Some(id), None);
            input.fields[1] = FieldInput { previous: Some("Password".into()), ..field(name, FieldKind::Text, value) };
            input
        };
        v.catalog.settings.reauth_reveal = true;
        assert!(save(&mut v, retyped("Password", None)).is_err());
        assert!(save(&mut v, retyped("Other", None)).is_err());
        assert_eq!(detail(&mut v, &id).unwrap().fields[1].value, None);
        // Between hidden types, or once it has been shown, it is a normal edit.
        let mut hidden = login(Some(id), None);
        hidden.fields[1].kind = FieldKind::SecretText;
        save(&mut v, hidden).unwrap();
        save(&mut v, retyped("Password", Some("first"))).unwrap();
        assert_eq!(detail(&mut v, &id).unwrap().fields[1].value.as_deref(), Some("first"));
        // Vaults that show secrets without asking are not affected.
        save(&mut v, login(Some(id), None)).unwrap();
        v.catalog.settings.reauth_reveal = false;
        save(&mut v, retyped("Password", None)).unwrap();
    }

    #[test]
    fn search_covers_visible_fields_but_not_secrets() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut v, _) = Vault::create(tmp.path(), b"pw", &options(), "aaaaaaaa").unwrap();
        let id = save(&mut v, login(None, Some("hunter2"))).unwrap();
        for hit in ["exam", "SAM", "tag:work", "type:website", "user:sam url:example", "created:>2000-01-01", "modified:<2999-01-01"] {
            assert_eq!(search(&v, hit), [id], "{hit}");
        }
        for miss in ["hunter2", "tag:home", "created:<2000-01-01", "created:nonsense", "exam zzz"] {
            assert!(search(&v, miss).is_empty(), "{miss}");
        }
        assert_eq!(parse_date("1970-01-02"), Some(DAY_MS));
        assert_eq!(parse_date("2026-12-10"), Some(20797 * DAY_MS));
    }

    #[test]
    fn attachments_trash_purge_and_cross_vault_copy() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut v, _) = Vault::create(&tmp.path().join("a"), b"pw", &options(), "aaaaaaaa").unwrap();
        let (mut w, _) = Vault::create(&tmp.path().join("b"), b"pw2", &options(), "aaaaaaaa").unwrap();
        let id = save(&mut v, login(None, Some("p"))).unwrap();
        attach(&mut v, &id, "key.pem", &b"attached"[..], &mut no_progress()).unwrap();
        let copy = copy_to(&v, &id, &mut w, &mut no_progress()).unwrap();
        let att = get(&w, &copy).unwrap().attachments[0].id;
        let mut out = Vec::new();
        read_attachment(&w, &copy, &att, &mut out, &mut no_progress()).unwrap();
        assert_eq!(out, b"attached");
        let object = v.object_path(&get(&v, &id).unwrap().attachments[0].version.object);
        set_trashed(&mut v, &[id], true).unwrap();
        assert_eq!(expire_trash(&mut v).unwrap(), 0);
        assert!(object.exists());
        purge(&mut v, &[id]).unwrap();
        assert!(!object.exists() && list(&v).is_empty());
    }
}
