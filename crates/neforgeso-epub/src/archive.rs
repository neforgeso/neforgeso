// SPDX-License-Identifier: AGPL-3.0-or-later
//! Rule 1: the archive. Programs find the files of a ZIP in different ways – by the directory at its end, by the headers in
//! front of the files, by the place or the size of the directory –, so all of these have to say the same.

use std::collections::BTreeSet;

use crate::{Files, MAX_BOOK, MAX_FILES, MAX_UNPACKED, Report, Rule};

const LOCAL: &[u8] = b"PK\x03\x04";
const CENTRAL: &[u8] = b"PK\x01\x02";
const END: &[u8] = b"PK\x05\x06";
const DESCRIPTOR: &[u8] = b"PK\x07\x08";
/// Points to the end record of a ZIP64 archive; stands right before [`END`].
const LOCATOR64: &[u8] = b"PK\x06\x07";
const MIMETYPE: &[u8] = b"application/epub+zip";
/// The longest path of a file in the book, in bytes. Every link is resolved to one.
const MAX_PATH: usize = 1024;

/// Bits of a file's flags: sizes and CRC follow the file; its name is in UTF-8. Bits 1 and 2 say how well it is packed.
const FOLLOWS: u16 = 1 << 3;
const UTF8: u16 = 1 << 11;
const ALLOWED: u16 = 0b110 | FOLLOWS | UTF8;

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
    let (mut files, mut seen) = (Files::new(), BTreeSet::new());
    for entry in entries {
        // A folder is not kept – its files say all there is to say –, but a program that unpacks the book makes it.
        let folder = entry.name.ends_with('/') && entry.content.is_empty();
        let name = if folder { &entry.name[..entry.name.len() - 1] } else { &entry.name };
        if let Err(why) = check_name(name) {
            refuse(name, format!("the name {why}"));
        }
        if !seen.insert(kernoid_codec::idna::nfc(name).to_lowercase()) {
            refuse(name, "the name is there twice; upper and lower case do not count".into());
        }
        if name.starts_with("META-INF/") && name != "META-INF/container.xml" {
            let what = if name == "META-INF/encryption.xml" {
                "encrypted files and obfuscated fonts are not allowed"
            } else {
                "only `container.xml` may be in `META-INF`"
            };
            refuse(name, what.into());
        }
        if !folder {
            files.insert(entry.name, entry.content);
        }
    }
    let first = book.get(30..38) == Some(b"mimetype") && u16_at(book, 26) == Some(8);
    let stored = u16_at(book, 8) == Some(0) && u16_at(book, 28) == Some(0);
    if !first || !stored || files.get("mimetype").map(Vec::as_slice) != Some(MIMETYPE) {
        refuse("", "the first file has to be `mimetype`, not compressed, with exactly `application/epub+zip`".into());
    }
    Some(files)
}

/// What EPUB 3.3 (4.2.3) says about names, and nothing that leads out of the book.
fn check_name(name: &str) -> Result<(), &'static str> {
    if name.split('/').any(|part| part.is_empty() || part.ends_with('.')) {
        return Err("has a part that is empty or ends with a dot");
    }
    if name.split('/').any(|part| part.len() > 255) || name.len() > MAX_PATH {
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

fn cut() -> String {
    "the archive is cut short".into()
}

/// Where the end record is: at the very end.
fn end(book: &[u8]) -> Result<usize, String> {
    if let Some(end) = book.len().checked_sub(22).filter(|&end| book[end..].starts_with(END)) {
        return if u16_at(book, end + 20) == Some(0) { Ok(end) } else { Err(cut()) };
    }
    let lowest = book.len().saturating_sub(22 + usize::from(u16::MAX));
    let comment = (lowest..book.len().saturating_sub(22))
        .any(|at| book[at..].starts_with(END) && u16_at(book, at + 20).map(usize::from) == Some(book.len() - at - 22));
    Err(if comment {
        "the archive has a comment at its end, which is not allowed: a second archive could hide in it".into()
    } else {
        "the archive is cut short, or something follows it".into()
    })
}

/// Walks through the archive without unpacking: how large it would get, and whether every program sees the same files.
/// kernoid's reader takes no limit for the whole archive and compares nothing (a wish to kernoid).
fn look(book: &[u8]) -> Result<(), String> {
    if book.len() > MAX_BOOK {
        return Err(format!("the book is larger than {} MiB, which is not read", MAX_BOOK >> 20));
    }
    let end = end(book)?;
    let short = |at| u16_at(book, end + at).ok_or_else(cut);
    let long = |at| u32_at(book, end + at).map(|value| value as usize).ok_or_else(cut);
    let (count, size, directory) = (short(10)?, long(12)?, long(16)?);
    if count == u16::MAX || usize::from(count) > MAX_FILES {
        return Err(format!("the book has more than {MAX_FILES} files"));
    }
    // Some programs look for the locator whatever the end record says.
    if book[..end].len().checked_sub(20).is_some_and(|at| book[at..].starts_with(LOCATOR64)) {
        return Err("the archive is in ZIP64, which no book of this size needs".into());
    }
    if short(4)? != 0 || short(6)? != 0 || short(8)? != count {
        return Err("the archive is one of several parts".into());
    }
    if directory.checked_add(size) != Some(end) {
        return Err("the directory of the archive does not end where its end record begins".into());
    }
    let (mut at, mut unpacked, mut places) = (directory, 0, Vec::new());
    for _ in 0..count {
        let header = book.get(at..end).filter(|rest| rest.starts_with(CENTRAL)).ok_or_else(cut)?;
        unpacked += u64::from(u32_at(header, 24).ok_or_else(cut)?);
        if unpacked > MAX_UNPACKED {
            return Err(format!("the book is larger than {} MiB when unpacked", MAX_UNPACKED >> 20));
        }
        let (place, length) = file(book, header)?;
        places.push(place);
        at += length;
    }
    if at != end {
        return Err("the directory of the archive has more in it than the end record counts".into());
    }
    places.sort_unstable();
    let mut before = 0;
    for (from, to) in places {
        if from != before {
            return Err(format!("the archive has a gap or files that overlap at byte {}", from.min(before)));
        }
        before = to;
    }
    if before != directory {
        return Err(format!("the archive has a gap at byte {before}, before its directory"));
    }
    Ok(())
}

/// Compares what the directory (`header`) says about a file with what stands at the file itself. Gives the bytes the file
/// takes with all that belongs to it, and the length of the entry in the directory.
fn file(book: &[u8], header: &[u8]) -> Result<((usize, usize), usize), String> {
    let length = |at| u16_at(header, at).map(usize::from).ok_or_else(cut);
    let (name, extra, comment) = (length(28)?, length(30)?, length(32)?);
    // CRC, packed size and unpacked size, four bytes each.
    let sums = header.get(16..28).ok_or_else(cut)?;
    let (packed, from) = (u32_at(header, 20).ok_or_else(cut)?, u32_at(header, 42).ok_or_else(cut)?);
    if [packed, from].contains(&u32::MAX) {
        return Err("the archive is in ZIP64, which no book of this size needs".into());
    }
    let named = header.get(46..46 + name).ok_or_else(cut)?;
    let shown = String::from_utf8_lossy(named);
    let from = from as usize;
    let local = book.get(from..).filter(|local| local.starts_with(LOCAL)).ok_or_else(cut)?;
    if u16_at(local, 26).map(usize::from) != Some(name) || local.get(30..30 + name) != Some(named) {
        return Err(format!("the archive has two names for {shown}"));
    }
    let flags = u16_at(header, 8).ok_or_else(cut)?;
    if flags & 1 != 0 {
        return Err(format!("{shown} is encrypted"));
    }
    if flags & !ALLOWED != 0 {
        return Err(format!("the archive has flags for {shown} that no book needs"));
    }
    if !named.is_ascii() && flags & UTF8 == 0 {
        return Err(format!(
            "the archive does not say that the name {shown} is in UTF-8, so some programs read another"
        ));
    }
    let local_sums = local.get(14..26).ok_or_else(cut)?;
    let follows = flags & FOLLOWS != 0;
    // Flags and method stand next to each other.
    if local.get(6..10) != header.get(8..12) || local_sums != sums && !(follows && local_sums == [0; 12]) {
        return Err(format!("the archive says two things about {shown}: at the file and in its directory"));
    }
    if u16_at(header, 34) != Some(0) {
        return Err("the archive is one of several parts".into());
    }
    let local_extra = u16_at(local, 28).map(usize::from).ok_or_else(cut)?;
    let extras = [header.get(46 + name..46 + name + extra), local.get(30 + name..30 + name + local_extra)];
    for extra in extras {
        if renames(extra.ok_or_else(cut)?) {
            return Err(format!("the archive has a second name for {shown} in an extra field"));
        }
    }
    let mut to = from + 30 + name + local_extra + packed as usize;
    if follows {
        let rest = book.get(to..).ok_or_else(cut)?;
        // The signature may be left out.
        let signed = rest.strip_prefix(DESCRIPTOR).is_some_and(|rest| rest.starts_with(sums));
        if !signed && !rest.starts_with(sums) {
            return Err(format!("the archive says two things about {shown}: after the file and in its directory"));
        }
        to += if signed { 16 } else { 12 };
    }
    Ok(((from, to), 46 + name + extra + comment))
}

/// Whether an extra field gives the file another name (Info-ZIP's Unicode Path), which some programs use and others do not.
fn renames(mut extra: &[u8]) -> bool {
    while let (Some(id), Some(length)) = (u16_at(extra, 0), u16_at(extra, 2)) {
        if id == 0x7075 {
            return true;
        }
        extra = extra.get(4 + usize::from(length)..).unwrap_or_default();
    }
    false
}
