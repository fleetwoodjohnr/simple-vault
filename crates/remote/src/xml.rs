//! Just enough XML reading for WebDAV and S3 listings: the text of each element, by local name.

use quick_xml::Reader;
use quick_xml::events::Event;
use simple_vault_core::{Error, Result};

pub enum Part<'a> {
    Open(&'a str),
    /// The element's name and the text directly inside it.
    Close(&'a str, &'a str),
}

pub fn walk(document: &str, mut visit: impl FnMut(Part)) -> Result<()> {
    let bad = || Error::Remote("the server's listing could not be read".into());
    let mut reader = Reader::from_str(document);
    reader.config_mut().expand_empty_elements = true;
    let mut text = String::new();
    loop {
        match reader.read_event().map_err(|_| bad())? {
            Event::Start(e) => {
                text.clear();
                let name = e.local_name();
                visit(Part::Open(name.as_ref()));
            }
            Event::Text(t) => text.push_str(&t),
            Event::CData(t) => text.push_str(&t),
            Event::GeneralRef(r) => match r.resolve_char_ref().map_err(|_| bad())? {
                Some(c) => text.push(c),
                None => text.push(match &*r {
                    "amp" => '&',
                    "lt" => '<',
                    "gt" => '>',
                    "quot" => '"',
                    "apos" => '\'',
                    _ => return Err(bad()),
                }),
            },
            Event::End(e) => {
                let name = e.local_name();
                visit(Part::Close(name.as_ref(), text.trim()));
                text.clear();
            }
            Event::Eof => return Ok(()),
            _ => {}
        }
    }
}
