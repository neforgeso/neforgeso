// SPDX-License-Identifier: AGPL-3.0-or-later
//! Rules 2, 3 and 4: what the book says about itself, its list of files and their order.

use std::collections::{BTreeMap, BTreeSet};

use kernoid_markup::xml::Event;

use crate::{Files, Report, Rule, content::resolve, xml};

const CONTAINER: &str = "META-INF/container.xml";
const OPF: &str = "http://www.idpf.org/2007/opf";
const DC: &str = "http://purl.org/dc/elements/1.1/";

/// How a file is looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Chapter,
    Svg,
    /// Which text goes with which sound, for reading along.
    Overlay,
    Css,
    /// Pictures, sounds, fonts, and the old table of contents, which nobody reads any more.
    Other,
}

/// What the rest of the check needs to know.
#[derive(Debug)]
pub(crate) struct Package {
    /// The files of the list, with their kinds.
    pub files: BTreeMap<String, Kind>,
    /// The table of contents.
    pub nav: Option<String>,
}

/// The core media types of EPUB 3.3 (3.2) without scripts.
fn kind(media: &str) -> Option<Kind> {
    Some(match media.split(';').next().unwrap_or_default().trim() {
        "application/xhtml+xml" => Kind::Chapter,
        "image/svg+xml" => Kind::Svg,
        "application/smil+xml" => Kind::Overlay,
        "text/css" => Kind::Css,
        "image/gif" | "image/jpeg" | "image/png" | "image/webp" => Kind::Other,
        "audio/mpeg" | "audio/mp4" | "audio/ogg" => Kind::Other,
        "font/ttf" | "font/otf" | "font/woff" | "font/woff2" => Kind::Other,
        "application/font-sfnt" | "application/vnd.ms-opentype" | "application/font-woff" => Kind::Other,
        "application/x-dtbncx+xml" => Kind::Other,
        _ => return None,
    })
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
    let mut roots = Vec::new();
    xml::read(CONTAINER, container, false, report, |_, event, _| {
        if let Event::Start(tag) | Event::Empty(tag) = event
            && tag.local == "rootfile"
        {
            roots.push(tag.attribute("full-path").unwrap_or_default().to_owned());
        }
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
    let (mut path, mut said) = (Vec::<String>::new(), BTreeMap::<&str, usize>::new());
    // The identifier the package names as its own, and those there are.
    let (mut own, mut ids) = (None, BTreeSet::new());
    let mut current = None;
    xml::read(&root, &files[&root], false, report, |report, event, line| match event {
        Event::Start(tag) | Event::Empty(tag) => {
            let get = |name| tag.attribute(name).unwrap_or_default().to_owned();
            let inside: Vec<&str> = path.iter().map(String::as_str).collect();
            current = None;
            match (inside.as_slice(), tag.local) {
                ([], local) => {
                    let version = get("version");
                    if local != "package" || tag.namespace != OPF {
                        report.refuse(Rule::Package, &root, None, "this is no package of an EPUB");
                    } else if version != "3" && !version.starts_with("3.") {
                        report.refuse(Rule::Package, &root, None, format!("EPUB {version:?}; it has to be EPUB 3"));
                    }
                    own = Some(get("unique-identifier"));
                }
                (["package", "metadata"], local @ ("identifier" | "title" | "language")) if tag.namespace == DC => {
                    current = ["identifier", "title", "language"].into_iter().find(|name| *name == local);
                    if local == "identifier" {
                        ids.insert(get("id"));
                    }
                }
                (["package", "metadata"], "meta")
                    if get("property") == "dcterms:modified" && tag.attribute("refines").is_none() =>
                {
                    current = Some("date of its last change (`dcterms:modified`)");
                }
                (["package", "manifest"], "item") => {
                    let item = Item {
                        href: get("href"),
                        media: get("media-type"),
                        nav: get("properties").split_whitespace().any(|one| one == "nav"),
                        line: line(tag.span.start),
                    };
                    let id = get("id");
                    if items.insert(id.clone(), item).is_some() {
                        report.refuse(
                            Rule::Files,
                            &root,
                            line(tag.span.start),
                            format!("two files have the id {id:?}"),
                        );
                    }
                }
                (["package", "spine"], "itemref") => {
                    spine.push((get("idref"), get("linear") != "no", line(tag.span.start)));
                }
                _ => {}
            }
            if matches!(event, Event::Start(_)) {
                path.push(tag.local.to_owned());
            } else {
                current = None;
            }
        }
        Event::Text(text) => {
            if let Some(name) = current
                && !text.text.trim().is_empty()
            {
                *said.entry(name).or_default() += 1;
                current = None;
            }
        }
        Event::End(_) => {
            path.pop();
            current = None;
        }
        _ => {}
    });
    for needed in ["identifier", "title", "language", "date of its last change (`dcterms:modified`)"] {
        if !said.contains_key(needed) {
            report.refuse(Rule::Package, &root, None, format!("the {needed} is missing"));
        }
    }
    if !own.is_some_and(|own| !own.is_empty() && ids.contains(&own)) {
        report.refuse(Rule::Package, &root, None, "`unique-identifier` names no identifier of the book");
    }

    let mut package = Package { files: BTreeMap::new(), nav: None };
    let mut navs = 0;
    let mut paths = BTreeMap::new();
    for (id, item) in &items {
        let Some(path) = resolve(&root, &item.href).filter(|path| files.contains_key(path)) else {
            let (rule, what) = if item.href.contains("://") || item.href.starts_with("//") {
                (Rule::Local, "is not in the book")
            } else {
                (Rule::Files, "is missing")
            };
            report.refuse(rule, &root, item.line, format!("the file {:?} {what}", item.href));
            continue;
        };
        let kind = kind(&item.media);
        if kind.is_none() {
            report.refuse(
                Rule::Files,
                &root,
                item.line,
                format!("{path}: files of type {:?} are not allowed", item.media),
            );
        }
        if item.nav {
            navs += 1;
            package.nav = Some(path.clone());
            if kind != Some(Kind::Chapter) {
                report.refuse(Rule::Package, &root, item.line, "the table of contents is no XHTML");
            }
        }
        if package.files.insert(path.clone(), kind.unwrap_or(Kind::Other)).is_some() {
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
    for (id, _, line) in &spine {
        let Some(path) = paths.get(id.as_str()) else {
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
