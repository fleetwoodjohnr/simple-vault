//! Rules for names and paths that come from outside: imports, packages and synced data.

use crate::{Error, Result};

/// One path component that can never climb out of its folder.
pub fn name(name: &str) -> Result<&str> {
    let bad =
        name.is_empty() || name == "." || name == ".." || name.len() > 255 || name.chars().any(|c| c == '/' || c == '\\' || c.is_control());
    if bad { Err(Error::invalid("that name is not allowed")) } else { Ok(name) }
}

/// A relative `/`-separated path made only of safe components.
pub fn relative(path: &str) -> Result<Vec<&str>> {
    if path.len() > 4096 {
        return Err(Error::Corrupt("path is too long".into()));
    }
    let parts: Vec<&str> = path.split('/').collect();
    for part in &parts {
        name(part).map_err(|_| Error::Corrupt("the archive contains an unsafe path".into()))?;
    }
    Ok(parts)
}

const WINDOWS_RESERVED: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9", "lpt1", "lpt2", "lpt3", "lpt4",
    "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Adjusts a safe name to what this operating system accepts when writing it out.
pub fn platform_name(name: &str) -> String {
    if cfg!(windows) { windows_name(name) } else { name.to_string() }
}

fn windows_name(name: &str) -> String {
    let mut out: String = name.chars().map(|c| if "<>:\"|?*".contains(c) { '_' } else { c }).collect();
    while out.ends_with('.') || out.ends_with(' ') {
        out.pop();
        out.push('_');
        break;
    }
    let stem = out.split('.').next().unwrap_or("").trim_end().to_ascii_lowercase();
    if WINDOWS_RESERVED.contains(&stem.as_str()) {
        out.insert(0, '_');
    }
    out
}

/// `name`, or `name (2)`, `name (3)`… before the extension, whichever `taken` first rejects.
pub fn free_name(name: &str, taken: impl Fn(&str) -> bool) -> String {
    if !taken(name) {
        return name.to_string();
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => name.split_at(i),
        _ => (name, ""),
    };
    (2..).map(|n| format!("{stem} ({n}){ext}")).find(|candidate| !taken(candidate)).expect("an unused number exists")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traversal_and_absolute_paths_are_rejected() {
        for bad in ["", "/etc/passwd", "../x", "a/../b", "a//b", "a/", "./a", "a\\..\\b", "a/\0", "a\nb"] {
            assert!(relative(bad).is_err(), "{bad:?}");
        }
        assert_eq!(relative("a/b c/..d/e..").unwrap().len(), 4);
        assert!(name(&"x".repeat(256)).is_err());
    }

    #[test]
    fn windows_names_are_defused() {
        assert_eq!(windows_name("CON.txt"), "_CON.txt");
        assert_eq!(windows_name("a:b?.txt"), "a_b_.txt");
        assert_eq!(windows_name("trailing."), "trailing_");
        assert_eq!(windows_name("fine.pdf"), "fine.pdf");
    }

    #[test]
    fn free_names_keep_the_extension() {
        let taken = |n: &str| n == "a.txt" || n == "a (2).txt";
        assert_eq!(free_name("a.txt", taken), "a (3).txt");
        assert_eq!(free_name(".env", |n| n == ".env"), ".env (2)");
    }
}
