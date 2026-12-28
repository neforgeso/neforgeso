// SPDX-License-Identifier: AGPL-3.0-or-later
//! Rule 1: the archive.

use std::collections::BTreeSet;

use crate::{Files, MAX_BOOK, MAX_FILES, MAX_UNPACKED, Report, Rule};

const LOCAL: &[u8] = b"PK\x03\x04";
const CENTRAL: &[u8] = b"PK\x01\x02";
const END: &[u8] = b"PK\x05\x06";
/// The first file: its name and, without compression, its content.
const MIMETYPE: &[u8] = b"mimetypeapplication/epub+zip";

/// Unpacks a book. `None` if that is not possible or not safe.
pub(crate) fn read(book: &[u8], report: &mut Report) -> Option<Files> {
    let mut refuse = |file: &str, what: String| report.refuse(Rule::Archive, file, None, what);
    if !book.starts_with(LOCAL) {
        refuse("", "this is not an EPUB: it is no ZIP archive".into());
        return None;
    }
    // Before anything is unpacked, which could fill the memory.
    if let Err(why) = look(book) {
        refuse("", why);
        return None;
    }
    let entries = match kernoid_codec::zip::read::entries(book) {
        Ok(entries) => entries,
        Err(why) => {
            refuse("", format!("the archive is damaged: {why}"));
            return None;
        }
    };
    let stored = u16_at(book, 8) == Some(0) && u16_at(book, 28) == Some(0);
    if !stored || book.get(30..30 + MIMETYPE.len()) != Some(MIMETYPE) || u16_at(book, 26) != Some(8) {
        refuse("", "the first file has to be `mimetype`, not compressed, with `application/epub+zip`".into());
    }
    let (mut files, mut seen) = (Files::new(), BTreeSet::new());
    for entry in entries {
        // A folder; its files say all there is to say.
        if entry.name.ends_with('/') && entry.content.is_empty() {
            continue;
        }
        if let Err(why) = check_name(&entry.name) {
            refuse(&entry.name, format!("the name {why}"));
        }
        if !seen.insert(kernoid_codec::idna::nfc(&entry.name).to_lowercase()) {
            refuse(&entry.name, "the name is there twice; upper and lower case do not count".into());
        }
        if entry.name.starts_with("META-INF/") && entry.name != "META-INF/container.xml" {
            let what = if entry.name == "META-INF/encryption.xml" {
                "encrypted files and obfuscated fonts are not allowed"
            } else {
                "only `container.xml` may be in `META-INF`"
            };
            refuse(&entry.name, what.into());
        }
        files.insert(entry.name, entry.content);
    }
    Some(files)
}

/// What EPUB 3.3 (4.2.3) says about names, and nothing that leads out of the book.
fn check_name(name: &str) -> Result<(), &'static str> {
    if name.split('/').any(|part| part.is_empty() || part.ends_with('.')) {
        return Err("has a part that is empty or ends with a dot");
    }
    if name.split('/').any(|part| part.len() > 255) || name.len() > 65535 {
        return Err("is too long");
    }
    if name.contains(|c: char| c.is_control() || "\"*:<>?\\|".contains(c)) {
        return Err("has a character that is not allowed");
    }
    Ok(())
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..)?.first_chunk().copied()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..)?.first_chunk().copied()?))
}

/// Walks through the directory of the archive without unpacking: how large it would get, and whether every reader sees the
/// same files. kernoid's reader takes no limit for the whole archive (a wish to kernoid).
fn look(book: &[u8]) -> Result<(), String> {
    if book.len() > MAX_BOOK {
        return Err(format!("the book is larger than {} MiB, which is not read", MAX_BOOK >> 20));
    }
    let end = book.len().checked_sub(22).filter(|&end| book[end..].starts_with(END));
    let end = end.ok_or("the archive is cut short, or something follows it")?;
    let cut = || "the archive is cut short".to_owned();
    let count = u16_at(book, end + 10).ok_or_else(cut)?;
    let mut at = u32_at(book, end + 16).ok_or_else(cut)? as usize;
    if count == u16::MAX || usize::from(count) > MAX_FILES {
        return Err(format!("the book has more than {MAX_FILES} files"));
    }
    let mut unpacked = 0;
    for _ in 0..count {
        let header = book.get(at..).filter(|rest| rest.starts_with(CENTRAL)).ok_or_else(cut)?;
        let (packed, size) = (u32_at(header, 20).ok_or_else(cut)?, u32_at(header, 24).ok_or_else(cut)?);
        let length = |at| u16_at(header, at).map(usize::from).ok_or_else(cut);
        let (name, extra, comment) = (length(28)?, length(30)?, length(32)?);
        let local = u32_at(header, 42).ok_or_else(cut)?;
        if [packed, size, local].contains(&u32::MAX) {
            return Err("the archive is in ZIP64, which no book of this size needs".into());
        }
        unpacked += u64::from(size);
        if unpacked > MAX_UNPACKED {
            return Err(format!("the book is larger than {} MiB when unpacked", MAX_UNPACKED >> 20));
        }
        // A file has its name twice; a reader may go by either.
        let local = book.get(local as usize..).ok_or_else(cut)?;
        let named = header.get(46..46 + name).ok_or_else(cut)?;
        if u16_at(local, 26).map(usize::from) != Some(name) || local.get(30..30 + name) != Some(named) {
            return Err(format!("the archive has two names for {}", String::from_utf8_lossy(named)));
        }
        at += 46 + name + extra + comment;
    }
    Ok(())
}
