// SPDX-License-Identifier: AGPL-3.0-or-later
//! One good book, and ways to change it.
#![allow(dead_code, reason = "each test file uses its own part")]

use kernoid_codec::zip::ZipWriter;
use neforgeso_epub::{Report, check};

pub const CONTAINER: &str = r#"<?xml version="1.0"?>
<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles>
<rootfile full-path="OPS/book.opf" media-type="application/oebps-package+xml"/></rootfiles></container>"#;
pub const PACKAGE: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="id">
<metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="id">urn:x:1</dc:identifier>
<dc:title>Titel</dc:title><dc:language>de</dc:language>
<meta property="dcterms:modified">2026-01-01T00:00:00Z</meta></metadata>
<manifest>
<item id="nav" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/>
<item id="one" href="text/one%20b.xhtml" media-type="application/xhtml+xml"/>
<item id="css" href="style.css" media-type="text/css"/>
<item id="svg" href="tree.svg" media-type="image/svg+xml"/>
</manifest>
<spine><itemref idref="one"/></spine></package>"#;
pub const NAV: &str = r#"<!DOCTYPE html>
<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops"><head><title>x</title></head>
<body><nav epub:type="toc"><ol><li><a href="text/one%20b.xhtml#start">Eins</a></li></ol></nav></body></html>"#;
pub const ONE: &str = r##"<?xml version="1.0" encoding="utf-8"?>
<!DOCTYPE html>
<html xmlns="http://www.w3.org/1999/xhtml" lang="de"><head><title>x</title><?page 1?>
<link rel="stylesheet" href="../style.css"/><link rel="license" href="https://example.org/licence"/>
<style>p { background: url(../tree.svg) }</style></head>
<body><p id="start">Text <a href="https://example.org">draußen</a> <a href="#start">hier</a></p>
<img src="../tree.svg" alt="Ein Baum"/><!-- MARK --></body></html>"##;
pub const CSS: &str = "@namespace url(http://www.w3.org/1999/xhtml);\np { color: red }\n";
pub const TREE: &str =
    r##"<svg xmlns="http://www.w3.org/2000/svg"><g id="a"/><rect fill="url(#a)"/><!-- MARK --></svg>"##;

pub type Book = Vec<(String, String)>;

pub fn good() -> Book {
    [
        ("mimetype", "application/epub+zip"),
        ("META-INF/container.xml", CONTAINER),
        ("OPS/book.opf", PACKAGE),
        ("OPS/nav.xhtml", NAV),
        ("OPS/text/one b.xhtml", ONE),
        ("OPS/style.css", CSS),
        ("OPS/tree.svg", TREE),
    ]
    .map(|(name, content)| (name.to_owned(), content.to_owned()))
    .into()
}

pub fn pack(book: &Book) -> Vec<u8> {
    let mut zip = ZipWriter::new(Vec::new(), "2026-01-01T00:00:00Z".parse().unwrap());
    book.iter().for_each(|(name, content)| zip.add(name, content.as_bytes()).unwrap());
    zip.finish().unwrap()
}

/// The good book with one text replaced in one file.
pub fn changed(file: &str, from: &str, to: &str) -> Report {
    let mut book = good();
    let content = &mut book.iter_mut().find(|(name, _)| name.ends_with(file)).unwrap().1;
    assert_eq!(content.matches(from).count(), 1, "{file}: {from}");
    *content = content.replace(from, to);
    check(&pack(&book))
}

/// The good book with several texts replaced and files added.
pub fn edited(changes: &[(&str, &str, &str)], added: &[(&str, &str)]) -> Vec<u8> {
    let mut book = good();
    for (file, from, to) in changes {
        let content = &mut book.iter_mut().find(|(name, _)| name.ends_with(file)).unwrap().1;
        assert_eq!(content.matches(from).count(), 1, "{file}: {from}");
        *content = content.replace(from, to);
    }
    book.extend(added.iter().map(|(name, content)| (name.to_string(), content.to_string())));
    pack(&book)
}
