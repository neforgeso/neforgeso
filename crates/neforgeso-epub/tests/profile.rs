// SPDX-License-Identifier: AGPL-3.0-or-later
//! One good book, and what each change to it breaks.

use std::collections::{BTreeMap, BTreeSet};

use kernoid_codec::zip::ZipWriter;
use neforgeso_epub::{Report, Rule, check};

const CONTAINER: &str = r#"<?xml version="1.0"?>
<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles>
<rootfile full-path="OPS/book.opf" media-type="application/oebps-package+xml"/></rootfiles></container>"#;
const PACKAGE: &str = r#"<?xml version="1.0" encoding="utf-8"?>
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
const NAV: &str = r#"<!DOCTYPE html>
<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops"><head><title>x</title></head>
<body><nav epub:type="toc"><ol><li><a href="text/one%20b.xhtml#start">Eins</a></li></ol></nav></body></html>"#;
const ONE: &str = r##"<?xml version="1.0" encoding="utf-8"?>
<!DOCTYPE html>
<html xmlns="http://www.w3.org/1999/xhtml" lang="de"><head><title>x</title><?page 1?>
<link rel="stylesheet" href="../style.css"/><link rel="license" href="https://example.org/licence"/>
<style>p { background: url(../tree.svg) }</style></head>
<body><p id="start">Text <a href="https://example.org">draußen</a> <a href="#start">hier</a></p>
<img src="../tree.svg" alt="Ein Baum"/><!-- MARK --></body></html>"##;
const CSS: &str = "@namespace url(http://www.w3.org/1999/xhtml);\np { color: red }\n";
const TREE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg"><g id="a"/><rect fill="url(#a)"/><!-- MARK --></svg>"##;

type Book = Vec<(String, String)>;

fn good() -> Book {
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

fn pack(book: &Book) -> Vec<u8> {
    let mut zip = ZipWriter::new(Vec::new(), "2026-01-01T00:00:00Z".parse().unwrap());
    book.iter().for_each(|(name, content)| zip.add(name, content.as_bytes()).unwrap());
    zip.finish().unwrap()
}

/// The good book with one text replaced in one file.
fn changed(file: &str, from: &str, to: &str) -> Report {
    let mut book = good();
    let content = &mut book.iter_mut().find(|(name, _)| name.ends_with(file)).unwrap().1;
    assert_eq!(content.matches(from).count(), 1, "{file}: {from}");
    *content = content.replace(from, to);
    check(&pack(&book))
}

fn broken(report: &Report) -> BTreeSet<Rule> {
    report.refused.iter().map(|one| one.rule).collect()
}

#[test]
fn a_good_book_keeps_every_rule() {
    assert_eq!(check(&pack(&good())), Report::default());
}

#[test]
fn what_is_allowed() {
    for body in [
        "<audio src=\"../tree.svg\"/>",
        "<math xmlns=\"http://www.w3.org/1998/Math/MathML\"><mi href=\"https://example.org\">x</mi></math>",
        "<img alt=\"\" src=\"data:image/png;base64,AA==\"/>",
        "<a href=\"mailto:a@example.org\">x</a>",
        "<p title=\"url(http://example.org)\">&lt;script&gt; onclick=</p>",
        "<table><tr><td>x</td></tr></table>",
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><style>a { fill: red }</style></svg>",
    ] {
        assert_eq!(changed("one b.xhtml", "<!-- MARK -->", body), Report::default(), "{body}");
    }
}

#[test]
fn each_rule_is_broken_alone() {
    use Rule::{Files, Local, Order, Package, Passive, Xml};
    let one = |body: &'static str| ("one b.xhtml", "<!-- MARK -->", body);
    let svg = |body: &'static str| ("tree.svg", "<!-- MARK -->", body);
    for ((file, from, to), rule) in [
        (("container.xml", "</rootfiles>", "<rootfile full-path=\"OPS/book.opf\"/></rootfiles>"), Package),
        (("book.opf", "version=\"3.0\"", "version=\"2.0\""), Package),
        (("book.opf", "<dc:title>Titel</dc:title>", ""), Package),
        (("book.opf", "<dc:title>Titel</dc:title>", "<dc:title> </dc:title>"), Package),
        (("book.opf", "<dc:language>de</dc:language>", "<dc:language/>"), Package),
        (("book.opf", "dcterms:modified", "dcterms:created"), Package),
        (("book.opf", "unique-identifier=\"id\"", "unique-identifier=\"other\""), Package),
        (("nav.xhtml", " epub:type=\"toc\"", ""), Package),
        (("book.opf", "<item id=\"css\" href=\"style.css\" media-type=\"text/css\"/>", ""), Files),
        (("book.opf", "text/css", "video/mp4"), Files),
        (("book.opf", "text/css", "text/javascript"), Files),
        (("book.opf", "id=\"css\"", "id=\"svg\""), Files),
        (("book.opf", "</manifest>", "<item id=\"z\" href=\"z.css\" media-type=\"text/css\"/></manifest>"), Files),
        (
            ("book.opf", "</manifest>", "<item id=\"z\" href=\"tree.svg\" media-type=\"image/svg+xml\"/></manifest>"),
            Files,
        ),
        (
            (
                "book.opf",
                "</manifest>",
                "<item id=\"z\" href=\"https://a/z.mp3\" media-type=\"audio/mpeg\"/></manifest>",
            ),
            Local,
        ),
        (("book.opf", "</spine>", "<itemref idref=\"svg\"/></spine>"), Order),
        (("book.opf", "</spine>", "<itemref idref=\"one\"/></spine>"), Order),
        (("book.opf", "</spine>", "<itemref idref=\"none\"/></spine>"), Order),
        (("book.opf", "<itemref idref=\"one\"/>", "<itemref idref=\"one\" linear=\"no\"/>"), Order),
        (("book.opf", "<itemref idref=\"one\"/>", "<itemref idref=\"nav\"/>"), Order),
        (one("<a href=\"none.xhtml\">x</a>"), Order),
        (one("<a href=\"/etc/passwd\">x</a>"), Order),
        (one("<img alt=\"\" src=\"../../../x.png\"/>"), Order),
        (("style.css", "color: red", "background: url(none.png)"), Order),
        (one("<script/>"), Passive),
        (one("<h:script xmlns:h=\"http://www.w3.org/1999/xhtml\"/>"), Passive),
        (one("<SCRIPT/>"), Passive),
        (one("<form/>"), Passive),
        (one("<iframe srcdoc=\"x\"/>"), Passive),
        (one("<p onclick=\"x()\"/>"), Passive),
        (one("<p xml:base=\"https://example.org/\"/>"), Passive),
        (one("<a href=\" java&#10;script:x()\">x</a>"), Passive),
        (one("<a href=\"data:text/html,x\">x</a>"), Passive),
        (one("<meta http-equiv=\"Refresh\" content=\"0;url=x\"/>"), Passive),
        (("one b.xhtml", "<?page 1?>", "<?xml-stylesheet href=\"x.xsl\"?>"), Passive),
        (svg("<script/>"), Passive),
        (svg("<a><set attributeName=\"href\" to=\"javascript:x()\"/></a>"), Passive),
        (one("<img alt=\"\" src=\"https://example.org/x.png\"/>"), Local),
        (one("<img alt=\"\" src=\"//example.org/x.png\"/>"), Local),
        (one("<img alt=\"\" src=\"\\\\example.org/x.png\"/>"), Local),
        (one("<img alt=\"\" src=\"../tree.svg\" srcset=\"../tree.svg 1x, https://example.org/x.png 2x\"/>"), Local),
        (one("<audio src=\"http://example.org/x.mp3\"/>"), Local),
        (one("<a href=\"#start\" ping=\"https://example.org\">x</a>"), Local),
        (one("<p style=\"background: u\\72l(https://example.org/x)\"/>"), Local),
        (one("<link rel=\"stylesheet\" href=\"https://example.org/x.css\"/>"), Local),
        (one("<link rel=\"stylesheet\" href=\"data:text/css,@import 'https://example.org'\"/>"), Local),
        (one("<link rel=\"preconnect\" href=\"https://example.org\"/>"), Local),
        (("one b.xhtml", "url(../tree.svg)", "url(https://example.org/x)"), Local),
        (("style.css", "p {", "@import 'https://example.org/x.css'; p {"), Local),
        (svg("<image href=\"https://example.org/x.png\"/>"), Local),
        (svg("<image xmlns:x=\"http://www.w3.org/1999/xlink\" x:href=\"https://example.org/x.png\"/>"), Local),
        (svg("<rect fill=\"url(https://example.org/x#a)\"/>"), Local),
        (one("<p>&nbsp;</p>"), Xml),
        (one("<p>"), Xml),
        (("one b.xhtml", "<!DOCTYPE html>", "<!DOCTYPE html [<!ENTITY a \"b\">]>"), Xml),
        (("tree.svg", "<svg", "<!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" \"x\"><svg"), Xml),
        (("one b.xhtml", "encoding=\"utf-8\"", "encoding=\"latin1\""), Xml),
    ] {
        let report = changed(file, from, to);
        assert_eq!(broken(&report), [rule].into(), "{file}: {to}\n{:#?}", report.refused);
    }
}

#[test]
fn places_are_named_with_their_lines() {
    let report = changed("one b.xhtml", "<!-- MARK -->", "\n<script/><p onload=\"\"/>");
    let said: Vec<String> = report.refused.iter().map(ToString::to_string).collect();
    let file = "OPS/text/one b.xhtml, line 8";
    assert_eq!(
        said,
        [format!("{file}: `<script>` is not allowed (rule 5)"), format!("{file}: `onload` runs a script (rule 5)")]
    );
    // Hints refuse nothing.
    let report = changed("one b.xhtml", "<!-- MARK -->", "<img src=\"../tree.svg\"/><a href=\"#none\">x</a>");
    assert_eq!((report.refused.len(), report.hints.len()), (0, 2));
    let many = changed("one b.xhtml", "<!-- MARK -->", &"<script/>".repeat(1005));
    assert_eq!((many.refused.len(), many.more), (1000, 5));
}

#[test]
fn the_archive() {
    let archive = |change: fn(&mut Book)| {
        let mut book = good();
        change(&mut book);
        broken(&check(&pack(&book)))
    };
    assert!(archive(|book| book.swap(0, 1)).contains(&Rule::Archive));
    assert!(archive(|book| book[0].1 = "application/zip".into()).contains(&Rule::Archive));
    assert!(archive(|book| drop(book.remove(1))).contains(&Rule::Archive));
    for name in ["META-INF/encryption.xml", "META-INF/other.xml"] {
        let mut book = good();
        book.push((name.into(), "<x/>".into()));
        assert_eq!(broken(&check(&pack(&book))), [Rule::Archive].into(), "{name}");
    }
    for name in ["OPS/STYLE.css", "OPS/a:b.css", "OPS/a."] {
        let mut book = good();
        book.push((name.into(), String::new()));
        assert!(broken(&check(&pack(&book))).contains(&Rule::Archive), "{name}");
    }

    // What kernoid's writer does not write is changed afterwards.
    let replaced = |from: &[u8], to: &[u8], only_first: bool| {
        let mut book = pack(&good());
        let places: Vec<usize> = (0..book.len() - from.len()).filter(|&at| book[at..].starts_with(from)).collect();
        assert_eq!(places.len(), 2, "in front of the file and in the directory");
        places.iter().take(if only_first { 1 } else { 2 }).for_each(|&at| book[at..at + to.len()].copy_from_slice(to));
        broken(&check(&book))
    };
    assert!(replaced(b"OPS/style.css", b"../../sty.css", false).contains(&Rule::Archive));
    assert_eq!(replaced(b"OPS/style.css", b"OPS/other.css", true), [Rule::Archive].into());

    assert_eq!(broken(&check(b"")), [Rule::Archive].into());
    assert_eq!(broken(&check(b"PK\x03\x04")), [Rule::Archive].into());
}

#[test]
fn a_small_archive_does_not_fill_the_memory() {
    let mut book = pack(&good());
    let end = book.len() - 22;
    let directory = u32::from_le_bytes(book[end + 16..end + 20].try_into().unwrap()) as usize;
    book[directory + 24..directory + 28].copy_from_slice(&(3u32 << 30).to_le_bytes());
    let report = check(&book);
    assert!(report.refused[0].what.contains("when unpacked"), "{report:?}");
}

#[test]
fn a_book_without_contents() {
    let report = changed("book.opf", " properties=\"nav\"", "");
    assert_eq!(broken(&report), [Rule::Package, Rule::Order].into(), "and it is a chapter now, not in the order");
}

/// Whatever is damaged, it is refused or read, and never stops the program.
#[test]
fn damaged_books_do_no_harm() {
    let book = pack(&good());
    (0..book.len()).for_each(|end| assert!(!check(&book[..end]).refused.is_empty()));
    for at in 0..book.len() {
        let mut book = book.clone();
        book[at] ^= 0xff;
        check(&book);
    }
    for (name, content) in good() {
        for at in (0..content.len()).filter(|&at| content.is_char_boundary(at)) {
            let mut cut = good();
            cut.iter_mut().find(|one| one.0 == name).unwrap().1.truncate(at);
            check(&pack(&cut));
        }
    }
}

/// Checks the books in the folder `NEFORGESO_BOOKS`: which keep the profile, and what the others break.
#[test]
#[ignore = "needs a folder of books"]
fn books() {
    let folder = std::env::var_os("NEFORGESO_BOOKS").expect("NEFORGESO_BOOKS names the folder");
    let mut books: Vec<_> = std::fs::read_dir(folder).unwrap().map(|one| one.unwrap().path()).collect();
    books.sort();
    let (mut kept, mut hints) = (0, 0);
    for path in books.iter().filter(|path| path.extension().is_some_and(|one| one == "epub")) {
        let report = check(&std::fs::read(path).unwrap());
        hints += usize::from(!report.hints.is_empty());
        if report.refused.is_empty() {
            kept += 1;
            continue;
        }
        let mut kinds = BTreeMap::new();
        report.refused.iter().for_each(|one| kinds.entry(one.rule).or_insert_with(Vec::new).push(one.to_string()));
        println!("{}", path.file_name().unwrap().display());
        kinds.values().for_each(|said| println!("  {} × {}", said.len(), said[0]));
    }
    println!("{kept} keep the profile, {hints} have hints");
}
