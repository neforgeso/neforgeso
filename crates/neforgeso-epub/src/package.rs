// SPDX-License-Identifier: AGPL-3.0-or-later
//! Rules 2, 3 and 4: what the book says about itself, its list of files and their order.

use std::collections::{BTreeMap, BTreeSet};

use kernoid_markup::xml::Event;

use crate::{Files, Report, Rule, content::resolve, xml};

const OCF: &str = "urn:oasis:names:tc:opendocument:xmlns:container";
/// The namespace of `epub:type`.
pub(crate) const OPS: &str = "http://www.idpf.org/2007/ops";

const CONTAINER: &str = "META-INF/container.xml";
const OPF: &str = "http://www.idpf.org/2007/opf";
const DC: &str = "http://purl.org/dc/elements/1.1/";
const MODIFIED: &str = "date of its last change (`dcterms:modified`)";

/// Whether this has the form of a language (BCP 47). No language has more than three letters, so `german` is none.
pub(crate) fn is_language(text: &str) -> bool {
    let mut parts = text.split('-');
    let first = parts.next().unwrap_or_default();
    let named = (2..=3).contains(&first.len()) && first.bytes().all(|c| c.is_ascii_alphabetic());
    let own = ["x", "i"].iter().any(|one| first.eq_ignore_ascii_case(one)) && text.len() > 2;
    (named || own) && parts.all(|one| (1..=8).contains(&one.len()) && one.bytes().all(|c| c.is_ascii_alphanumeric()))
}

/// How a file is looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Chapter,
    Svg,
    /// Which text goes with which sound, for reading along.
    Overlay,
    Css,
    /// Pictures, sounds and fonts.
    Media,
    /// The old table of contents, which nobody reads any more.
    Ncx,
}

/// What the rest of the check needs to know.
#[derive(Debug)]
pub(crate) struct Package {
    /// The files of the list, with their kinds.
    pub files: BTreeMap<String, Kind>,
    /// The table of contents.
    pub nav: Option<String>,
    /// The media types of those files that have one the profile knows.
    pub media: BTreeMap<String, String>,
    /// The chapters in the order of reading, without those beside it (`linear="no"`).
    pub order: Vec<String>,
}

/// The core media types of EPUB 3.3 (3.2) without scripts, and how the names of such files end: some programs go by that.
fn kind(media: &str) -> Option<(Kind, &'static [&'static str])> {
    Some(match media {
        "application/xhtml+xml" => (Kind::Chapter, &["xhtml", "html", "htm", "xht", "xml"]),
        "image/svg+xml" => (Kind::Svg, &["svg"]),
        "application/smil+xml" => (Kind::Overlay, &["smil"]),
        "text/css" => (Kind::Css, &["css"]),
        "image/gif" => (Kind::Media, &["gif"]),
        "image/jpeg" => (Kind::Media, &["jpg", "jpeg", "jpe", "jfif"]),
        "image/png" => (Kind::Media, &["png"]),
        "image/webp" => (Kind::Media, &["webp"]),
        "audio/mpeg" => (Kind::Media, &["mp3", "mpga"]),
        "audio/mp4" => (Kind::Media, &["m4a", "mp4", "aac"]),
        "audio/ogg" => (Kind::Media, &["opus", "ogg", "oga"]),
        "font/ttf" | "font/otf" | "application/font-sfnt" | "application/vnd.ms-opentype" => {
            (Kind::Media, &["ttf", "otf", "ttc", "otc"])
        }
        "font/woff" | "application/font-woff" => (Kind::Media, &["woff"]),
        "font/woff2" => (Kind::Media, &["woff2"]),
        "application/x-dtbncx+xml" => (Kind::Ncx, &["ncx"]),
        _ => return None,
    })
}

/// Whether a picture, sound or font begins as one of its type has to; anything else could be a page or a style sheet.
fn begins_right(media: &str, bytes: &[u8]) -> bool {
    let begins = |all: &[&[u8]]| all.iter().any(|one| bytes.starts_with(one));
    match media {
        "image/gif" => begins(&[b"GIF87a", b"GIF89a"]),
        "image/jpeg" => begins(&[b"\xff\xd8\xff"]),
        "image/png" => begins(&[b"\x89PNG\r\n\x1a\n"]),
        "image/webp" => begins(&[b"RIFF"]) && bytes.get(8..12) == Some(b"WEBP"),
        // With a tag in front, or right with the first frame.
        "audio/mpeg" => begins(&[b"ID3"]) || matches!(bytes, [0xff, second, ..] if second & 0xe0 == 0xe0),
        "audio/mp4" => bytes.get(4..8) == Some(b"ftyp"),
        "audio/ogg" => begins(&[b"OggS"]),
        "font/woff" | "application/font-woff" => begins(&[b"wOFF"]),
        "font/woff2" => begins(&[b"wOF2"]),
        _ => begins(&[b"\0\x01\0\0", b"OTTO", b"true", b"ttcf"]),
    }
}

/// Whether an MP4 says that its sound lies in another file, or cannot be followed far enough to know. Players load that
/// file: `rmra` leads to another film, and `dref` may name where the data is; `cmov` is packed and could hide both.
fn leads_elsewhere(bytes: &[u8]) -> bool {
    let number = |bytes: &[u8], at: usize| Some(u32::from_be_bytes(bytes.get(at..)?.first_chunk().copied()?) as usize);
    let mut rest = bytes;
    // Some files end with zeros.
    while rest.iter().any(|byte| *byte != 0) {
        let (Some(short), Some(kind)) = (number(rest, 0), rest.get(4..8)) else { return true };
        let (size, least) = match short {
            0 => (rest.len(), 8),
            1 => {
                let (Some(high), Some(low)) = (number(rest, 8), number(rest, 12)) else { return true };
                (if high == 0 { low } else { usize::MAX }, 16)
            }
            _ => (short, 8),
        };
        if size < least {
            return true;
        }
        // The last one may be cut short.
        let (part, after) = rest.split_at(size.min(rest.len()));
        rest = after;
        // The sound itself may hold any bytes, and nothing in it is followed.
        if matches!(kind, b"mdat" | b"free" | b"skip" | b"wide") {
            continue;
        }
        for (at, word) in part.windows(4).enumerate() {
            match word {
                b"rmra" | b"cmov" => return true,
                b"dref" => {
                    // Each entry: size, kind, version and flags; the lowest flag says that the data is in this file.
                    let count = number(part, at + 8).unwrap_or(usize::MAX);
                    let mut entry = at + 12;
                    for _ in 0..count.min(16) {
                        let (Some(size), Some(flags)) = (number(part, entry), number(part, entry + 8)) else {
                            return true;
                        };
                        if flags & 1 == 0 || size < 12 {
                            return true;
                        }
                        entry += size;
                    }
                    if count > 16 {
                        return true;
                    }
                }
                _ => {}
            }
        }
    }
    false
}

/// `2026-01-31T12:00:00Z`, the only way EPUB 3.3 (5.5.5) allows.
fn is_date(text: &str) -> bool {
    let form = text.len() == 20
        && text.bytes().zip(b"0000-00-00T00:00:00Z").all(|(byte, form)| match form {
            b'0' => byte.is_ascii_digit(),
            _ => byte == *form,
        });
    let within = |from: usize, least, most| {
        text.get(from..from + 2).and_then(|part| part.parse::<u8>().ok()).is_some_and(|n| (least..=most).contains(&n))
    };
    form && within(5, 1, 12) && within(8, 1, 31) && within(11, 0, 23) && within(14, 0, 59) && within(17, 0, 60)
}

#[derive(Debug, Default)]
struct Item {
    href: String,
    media: String,
    nav: bool,
    line: Option<usize>,
}

/// Where the package is.
fn root(files: &Files, report: &mut Report) -> Option<String> {
    let Some(container) = files.get(CONTAINER) else {
        report.refuse(Rule::Archive, CONTAINER, None, "it is missing");
        return None;
    };
    let (mut roots, mut path) = (Vec::new(), Vec::new());
    xml::read(CONTAINER, container, false, report, |report, event, line| match event {
        Event::Start(tag) | Event::Empty(tag) => {
            let name = if tag.namespace == OCF { tag.local } else { "" };
            let place = path.iter().map(String::as_str).eq(["container", "rootfiles"]);
            if place && name == "rootfile" {
                roots.push(tag.attribute("full-path").unwrap_or_default().to_owned());
            } else if tag.local == "rootfile" {
                let what = "`<rootfile>` in another place or namespace than EPUB's";
                report.refuse(Rule::Package, CONTAINER, line(tag.span.start), what);
            }
            if matches!(event, Event::Start(_)) {
                path.push(name.to_owned());
            }
        }
        Event::End(_) => drop(path.pop()),
        _ => {}
    });
    if roots.len() != 1 {
        report.refuse(Rule::Package, CONTAINER, None, format!("it names {} packages, not one", roots.len()));
    }
    let root = roots.into_iter().next()?;
    if !files.contains_key(&root) {
        report.refuse(Rule::Package, CONTAINER, None, format!("the package {root:?} is missing"));
        return None;
    }
    Some(root)
}

pub(crate) fn read(files: &Files, report: &mut Report) -> Option<Package> {
    let root = root(files, report)?;
    let (mut items, mut spine) = (BTreeMap::<String, Item>::new(), Vec::new());
    let (mut path, mut said) = (Vec::<String>::new(), BTreeSet::<&str>::new());
    // The identifier the package names as its own, and those that say something.
    let (mut own, mut ids) = (None, BTreeSet::new());
    let mut parts = [("metadata", 0), ("manifest", 0), ("spine", 0)];
    // What is being read about the book, its text so far, and its id.
    let mut current: Option<(&str, String, String)> = None;
    xml::read(&root, &files[&root], false, report, |report, event, line| match event {
        Event::Start(tag) | Event::Empty(tag) => {
            let get = |name| tag.attribute(name).unwrap_or_default().to_owned();
            let at = || line(tag.span.start);
            // Only the uppermost elements matter.
            let inside = match path.as_slice() {
                [] => "",
                [package] if package == "package" => "package",
                [package, part] if package == "package" => part.as_str(),
                _ => "deeper",
            };
            let part = matches!(tag.local, "metadata" | "manifest" | "spine") && inside == "package";
            let entry = matches!(tag.local, "item" | "itemref") && matches!(inside, "manifest" | "spine");
            if tag.namespace != OPF && (part || entry) {
                let what =
                    format!("`<{}>` is in the namespace {:?}, not in that of the package", tag.local, tag.namespace);
                report.refuse(Rule::Package, &root, at(), what);
            }
            current = None;
            match (inside, tag.local) {
                ("", local) => {
                    let version = get("version");
                    if local != "package" || tag.namespace != OPF {
                        report.refuse(Rule::Package, &root, None, "this is no package of an EPUB");
                    } else if version != "3" && !version.starts_with("3.") {
                        report.refuse(Rule::Package, &root, None, format!("EPUB {version:?}; it has to be EPUB 3"));
                    }
                    own = Some(get("unique-identifier"));
                }
                ("metadata", local) if tag.namespace == DC => {
                    current = ["identifier", "title", "language"]
                        .into_iter()
                        .find(|name| *name == local)
                        .map(|name| (name, String::new(), get("id")));
                }
                _ if tag.namespace != OPF => {}
                ("package", local) => {
                    parts.iter_mut().filter(|(name, _)| *name == local).for_each(|(_, count)| *count += 1);
                }
                ("metadata", "meta") if get("property") == "dcterms:modified" && tag.attribute("refines").is_none() => {
                    current = Some((MODIFIED, String::new(), String::new()));
                }
                ("manifest", "item") => {
                    let item = Item {
                        href: get("href"),
                        media: get("media-type").split(';').next().unwrap_or_default().trim().to_owned(),
                        nav: get("properties").split_whitespace().any(|one| one == "nav"),
                        line: at(),
                    };
                    let id = get("id");
                    if items.insert(id.clone(), item).is_some() {
                        report.refuse(Rule::Files, &root, at(), format!("two files have the id {id:?}"));
                    }
                }
                ("spine", "itemref") => spine.push((get("idref"), get("linear") != "no", at())),
                _ => {}
            }
            if matches!(event, Event::Start(_)) {
                path.push(if tag.namespace == OPF { tag.local.to_owned() } else { String::new() });
            } else {
                current = None;
            }
        }
        Event::Text(text) => {
            if let Some((_, said, _)) = &mut current {
                said.push_str(&text.text);
            }
        }
        Event::End(end) => {
            path.pop();
            let Some((name, text, id)) = current.take().filter(|(_, text, _)| !text.trim().is_empty()) else { return };
            if name == MODIFIED && !is_date(text.trim()) {
                let what = format!("the {MODIFIED} is {:?}, not like 2026-01-31T12:00:00Z", text.trim());
                report.refuse(Rule::Package, &root, line(end.span.start), what);
            }
            if name == "language" && !is_language(text.trim()) {
                let what = format!("{:?} is no language, like `en`", text.trim());
                report.hint(Rule::Package, &root, line(end.span.start), what);
            }
            if name == "identifier" {
                ids.insert(id);
            }
            said.insert(name);
        }
        _ => {}
    });
    for (part, count) in parts {
        if count != 1 {
            report.refuse(Rule::Package, &root, None, format!("it has `<{part}>` {count} times, not once"));
        }
    }
    for needed in ["identifier", "title", "language", MODIFIED] {
        if !said.contains(needed) {
            report.refuse(Rule::Package, &root, None, format!("the {needed} is missing"));
        }
    }
    if !own.is_some_and(|own| !own.is_empty() && ids.contains(&own)) {
        report.refuse(Rule::Package, &root, None, "`unique-identifier` names no identifier of the book");
    }

    let mut package = Package { files: BTreeMap::new(), nav: None, media: BTreeMap::new(), order: Vec::new() };
    let mut navs = 0;
    let mut paths = BTreeMap::new();
    for (id, item) in &items {
        // The path is kept once, however many entries name it.
        let path = resolve(&root, &item.href).and_then(|path| files.get_key_value(&path));
        let Some((path, bytes)) = path else {
            let (rule, what) = if item.href.contains("://") || item.href.starts_with("//") {
                (Rule::Local, "is not in the book")
            } else {
                (Rule::Files, "is missing")
            };
            report.refuse(rule, &root, item.line, format!("the file {:?} {what}", item.href));
            continue;
        };
        let known = kind(&item.media);
        let wrong = match known {
            None => format!("files of type {:?} are not allowed", item.media),
            Some((_, endings)) if !endings.contains(&ending(path).as_str()) => {
                format!("the name of a file of type {:?} has to end with {}", item.media, endings.join(" or "))
            }
            Some((Kind::Media, _)) if !begins_right(&item.media, bytes) => {
                format!("its content is not of the type {:?}, or it is encrypted or obfuscated", item.media)
            }
            _ if item.media == "audio/mp4" && leads_elsewhere(bytes) => {
                "it says that its sound is in another file, or cannot be followed".into()
            }
            _ => String::new(),
        };
        if !wrong.is_empty() {
            report.refuse(Rule::Files, &root, item.line, format!("{path}: {wrong}"));
        }
        let kind = known.map_or(Kind::Media, |(kind, _)| kind);
        if known.is_some() {
            package.media.insert(path.clone(), item.media.clone());
        }
        if item.nav {
            navs += 1;
            package.nav = Some(path.clone());
            if kind != Kind::Chapter {
                report.refuse(Rule::Package, &root, item.line, "the table of contents is no XHTML");
            }
        }
        if package.files.insert(path.clone(), kind).is_some() {
            report.refuse(Rule::Files, &root, item.line, format!("{path} is listed twice"));
        }
        paths.insert(id.as_str(), path);
    }
    if navs != 1 {
        let what = format!("it names {navs} tables of contents (`properties=\"nav\"`), not one");
        report.refuse(Rule::Package, &root, None, what);
    }
    for name in files.keys() {
        if !package.files.contains_key(name) && name != "mimetype" && *name != root && !name.starts_with("META-INF/") {
            report.refuse(Rule::Files, name, None, "it is in the archive, but the package does not list it");
        }
    }

    let mut placed = BTreeSet::new();
    for (id, linear, line) in &spine {
        let Some(&path) = paths.get(id.as_str()) else {
            // If the file is missing, that has been said.
            if !items.contains_key(id) {
                report.refuse(Rule::Order, &root, *line, format!("the order names {id:?}, which is no file"));
            }
            continue;
        };
        if package.files[path] != Kind::Chapter {
            report.refuse(Rule::Order, &root, *line, format!("{path}: only chapters in XHTML may be in the order"));
        }
        if !placed.insert(path) {
            report.refuse(Rule::Order, &root, *line, format!("{path} is in the order twice"));
        } else if *linear && package.files[path] == Kind::Chapter {
            package.order.push(path.clone());
        }
    }
    if !spine.iter().any(|(_, linear, _)| *linear) {
        report.refuse(Rule::Order, &root, None, "the order of the chapters is empty");
    }
    for (path, kind) in &package.files {
        if *kind == Kind::Chapter && !placed.contains(path) && package.nav.as_ref() != Some(path) {
            report.refuse(Rule::Order, path, None, "this chapter is not in the order");
        }
    }
    Some(package)
}

/// What stands after the last dot of a name, in lower case.
fn ending(path: &str) -> String {
    let name = path.rsplit('/').next().unwrap_or_default();
    name.rsplit_once('.').map(|(_, ending)| ending.to_ascii_lowercase()).unwrap_or_default()
}
