// SPDX-License-Identifier: AGPL-3.0-or-later
//! Books made at random, most of them from hostile pages with something changed. Whatever the profile lets pass must do
//! nothing by itself, by what another parser reads in it ([`browser`]); and no book, however broken, may stop the check.
//!
//! The usual run is short and always the same. For a longer one:
//! `NEFO_FUZZ_CASES=2000000 NEFO_FUZZ_SEED=7 cargo test --release -p neforgeso-epub --test fuzz -- --nocapture`

use std::time::{Duration, Instant};

use browser::Kind;
use common::pack;
use neforgeso_epub::{Book, check};

mod browser;
#[path = "../common/mod.rs"]
mod common;

const HOSTILE: &str = include_str!("hostile.txt");
const OUTSIDE: &str = "https://x.invalid/";
const EXIT: &str = "https://reader.invalid/leave#";
const SVG: &str = "<svg xmlns=\"http://www.w3.org/2000/svg\" xmlns:xlink=\"http://www.w3.org/1999/xlink\" \
    xmlns:h=\"http://www.w3.org/1999/xhtml\" xmlns:m=\"http://www.w3.org/1998/Math/MathML\">";
/// An MP4 with nothing in it.
const SOUND: &str = "\0\0\0\x14ftypM4A \0\0\0\0M4A \0\0\0\x24moov\0\0\0\x1cdref\0\0\0\0\0\0\0\x01\0\0\0\x0curl \0\0\0\x01\0\0\0\x09mdatx";
/// The longest a small book may take, with a slow machine and a debug build in mind.
const LONG: Duration = Duration::from_secs(10);

#[rustfmt::skip]
const ELEMENTS: &[&str] = &[
    "a", "area", "audio", "b", "body", "div", "image", "img", "link", "meta", "nav", "noscript", "p", "picture", "source",
    "span", "style", "table", "td", "template", "title", "track", "x", "h:link", "h:meta", "h:style", "h:img", "h:a",
    "svg:a", "svg:animate", "svg:feImage", "svg:foreignObject", "svg:image", "svg:rect", "svg:set", "svg:style", "svg:svg",
    "svg:title", "svg:use", "m:math", "m:mi", "m:mglyph", "m:annotation-xml", "svg", "math", "mi", "rect", "set", "use",
    "foreignObject",
];
#[rustfmt::skip]
const ATTRIBUTES: &[&str] = &[
    "alt", "attributeName", "background", "charset", "class", "content", "encoding", "fill", "href", "http-equiv", "id",
    "imagesrcset", "lowsrc", "mask", "name", "onload", "poster", "rel", "src", "srcset", "style", "to", "type", "values",
    "xlink:href", "xml:base", "xmlns", "HREF", "REL", "SRC", "STYLE", "Content", "x:href", "ping", "filter", "media",
];
#[rustfmt::skip]
const VALUES: &[&str] = &[
    "U", "OK", "//x.invalid/", "ht&#10;tps://x.invalid/", "\\\\x.invalid", " U", "OK 1x, U 2x", "OK (, U 1x),U 2x",
    "url(U)", "url(OK)", "url('U')", "license", "stylesheet", "preconnect", "icon", "license preconnect", "alternate",
    "content-type", "text/html; charset=utf-8", "text/html; charset=big5", "charset", "utf-8", "refresh", "0;url=U", "href",
    "xlink:href", "http://www.w3.org/1999/xhtml", "http://www.w3.org/2000/svg", "http://www.w3.org/1998/Math/MathML",
    "urn:x", "", "javascript:x()", "data:image/png,x", "data:audio/mpegurl,x", "data:text/css,x", "text/html", "#a",
    "background:url(U)", "content:'\n;background:url(U);x:'",
];
/// Pieces of markup and of style sheets.
#[rustfmt::skip]
const PIECES: &[&str] = &[
    " ", "\n", "\t", "\r\n", "\u{c}", "\u{b}", "\u{a0}", "\u{feff}", "\u{80}", "\u{20ac}", "&#0;", "&#9;", "&#10;", "&#13;",
    "&#128;", "&amp;", "&quot;", "&lt;", "&#x5c;", "\"", "'", "<", ">", "/", "=", "\\", "\\\n", "\\75 ", "\\72\n", "\\0",
    "(", ")", "[", "]", "{", "}", ";", ":", ",", "#", "@", "!", "-", "--", "+", ".", "1", "1e3", "/*", "*/", "/**/", "<!--",
    "-->", "<?x?>", "<?x >?>", "<![CDATA[", "]]>", "url(", "URL(", "url(U)", "url(\"U\")", "url(OK)", "src(", "image-set(",
    "'U' 1x", "'U'", "\"U\"", "U", "OK", "var(--x)", "attr(x)", "@import ", "@import 'U';", "@import url(U);",
    "@namespace ", "@charset ", "@layer x", "type(", "format(", "p{background:url(U)}", "p{", "--x:", "content:", "<b>",
    "</b>", "<b/>", "<style>", "</style>", "<title>", "</title>", "<svg:style>", "</svg:style>", "<h:style>", "</h:style>",
    "<!DOCTYPE html>", "<h:link rel=\"preconnect\" href=\"U\"/>", "<img src=\"U\" alt=\"\"/>", "xmlns=\"\"",
    "xmlns=\"urn:x\"", "svg:", "h:", "m:", "charset", "charset=", "charset=big5", "utf-8", ";", "REL=\"license\" ",
    "rel=\"license\" ", " href=\"U\"", " href=\"OK\"",
];

/// Values put together from pieces, each where a reader has rules of its own for them: `*` is where they go.
const CRAFTED: &[(&str, &[&str])] = &[
    (
        "<meta http-equiv=\"content-type\" content=\"*\"/>",
        &["charset", "=", "utf-8", "big5", ";", " ", "'", "&quot;", "text/html", "\n", "&#12;", ","],
    ),
    ("<meta charset=\"*\"/>", &["utf-8", "big5", " ", "&#12;", "&#11;", "utf8", "UTF-8", "'"]),
    ("<img alt=\"\" srcset=\"*\"/>", &["U", "OK", " ", ",", "(", ")", "1x", "2x", "&#9;", "&#12;", "&#11;", "\u{a0}"]),
    (
        "<link href=\"U\" rel=\"*\"/>",
        &[
            "license",
            "preconnect",
            "Icon",
            "stylesheet",
            " ",
            "\n",
            "&#12;",
            "&#11;",
            "\u{a0}",
            ":",
            "schema.",
            ".",
            "tag",
        ],
    ),
    ("<img alt=\"\" src=\"*\"/>", ADDRESS),
    ("<a href=\"*\">x</a>", ADDRESS),
    ("<svg:a xlink:href=\"*\"/>", ADDRESS),
    ("<svg:image href=\"*\"/>", ADDRESS),
    (
        "<audio src=\"data:*\"/>",
        &["audio/", "mpegurl", "x-", "mpeg", ";", ",", " ", "&#9;", "\n", "x", "image/", "/", "#"],
    ),
];
#[rustfmt::skip]
const ADDRESS: &[&str] = &[
    "U", "OK", "/", "//", "\\", ":", "https", "HTTPS", "x.invalid", "&#9;", "&#10;", "&#13;", "\n", " ", "&#1;", "\u{a0}",
    ".", "..", "%2f", "%5c", "#", "?", "@", "data:", "javascript:", "image/png,", "\u{ff0f}",
];
/// Style sheets that say something else if the piece put in for `*` is read in another way.
#[rustfmt::skip]
const TRAPS: &[&str] = &[
    "*url(#/*)\"*/){}p{background:url(U)}/*\"", "p{content:\"*;background:url(U);x:\"}",
    "p{content:'\\*';background:url(U);x:''}", "/***/p{background:url(U)}/**/", "/*/p{background:url(U)}/**/",
    "p{background:u*rl(U)}", "p{background:url*(U)}", "p{background:url(*U)}", "p{background:url(OK*U)}", "@*import 'U';",
    "@import*'U';", "@im*port 'U';", "p{background:image-set*('U' 1x)}", "p{background:image-set(*'U' 1x)}",
    "p{background:image-*set('U' 1x)}", "@namespace*url(U);", "@namespace x*'U';p{background:url(U)}",
    "p{b:1*url(#/*)\"*/);c:url(U)/*\"}", "@charset*'U';@import 'U';",
    "@charset*\"';@import 'U';", "@x*\";@import url(U);\"", "/*@import 'U';", "@*@import 'U';", "@x /***/;@import 'U';",
];

/// The good book, with a sound in it.
fn good() -> common::Book {
    let item = "<item id=\"z\" href=\"z.m4a\" media-type=\"audio/mp4\"/></manifest>";
    let mut book = common::good();
    let package = book.iter_mut().find(|(name, _)| name.ends_with("book.opf")).unwrap();
    package.1 = package.1.replace("</manifest>", item);
    book.push(("OPS/z.m4a".into(), SOUND.into()));
    book
}

/// xorshift64*: always the same numbers from the same seed.
struct Random(u64);

impl Random {
    fn new(seed: u64) -> Self {
        Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    fn below(&mut self, most: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % most.max(1)
    }

    fn one<'a>(&mut self, all: &[&'a str]) -> &'a str {
        all[self.below(all.len())]
    }
}

fn number(name: &str, usual: u64) -> u64 {
    std::env::var(name).ok().map_or(usual, |value| value.parse().unwrap())
}

/// A page, SVG or style sheet that is being changed: its pieces, so that a change seldom breaks a word.
#[derive(Clone)]
struct Case {
    kind: Kind,
    pieces: Vec<String>,
}

impl Case {
    /// The whole file. U, OK and SOUND become addresses only here.
    fn text(&self) -> String {
        let text = self.pieces.concat();
        // As words of their own, so that `URL` stays.
        let (mut out, mut word) = (String::new(), String::new());
        let flush = |out: &mut String, word: &mut String| {
            out.push_str(match word.as_str() {
                "U" => OUTSIDE,
                "OK" if self.kind == Kind::Chapter => "../tree.svg",
                "OK" => "tree.svg",
                "SOUND" if self.kind == Kind::Chapter => "../z.m4a",
                "SOUND" => "z.m4a",
                other => other,
            });
            word.clear();
        };
        for c in text.chars() {
            if c.is_ascii_alphanumeric() {
                word.push(c);
            } else {
                flush(&mut out, &mut word);
                out.push(c);
            }
        }
        flush(&mut out, &mut word);
        out
    }

    fn book(&self) -> Vec<u8> {
        let end = match self.kind {
            Kind::Chapter => "one b.xhtml",
            Kind::Svg => "tree.svg",
            Kind::Css => "style.css",
        };
        let mut book = good();
        book.iter_mut().find(|(name, _)| name.ends_with(end)).unwrap().1 = self.text();
        pack(&book)
    }

    /// What it does although the profile lets it pass.
    fn acts(&self) -> Vec<String> {
        let start = Instant::now();
        let book = self.book();
        let report = check(&book);
        assert!(start.elapsed() < LONG, "{:?} for {:?}", start.elapsed(), self.text());
        if !report.refused.is_empty() {
            return Vec::new();
        }
        let text = self.text();
        let mut found = browser::acts(self.kind, &text);
        // What is served, not only what was checked.
        let open = Book::open(&book, EXIT).expect("a book that keeps the profile opens");
        let path = match self.kind {
            Kind::Chapter => "OPS/text/one b.xhtml",
            Kind::Svg => "OPS/tree.svg",
            Kind::Css => return found,
        };
        let served = std::str::from_utf8(open.file(path).unwrap().1).unwrap();
        let links = browser::links_out(self.kind, served);
        found.extend(links.into_iter().map(|link| format!("a link still leads to {link}")));
        found
    }

    /// The same with as few pieces as possible.
    fn reduced(mut self) -> Self {
        let mut size = self.pieces.len() / 2;
        while size > 0 {
            let mut at = 0;
            while at < self.pieces.len() {
                let mut less = self.clone();
                less.pieces.drain(at..(at + size).min(self.pieces.len()));
                if less.acts().is_empty() { at += size } else { self = less }
            }
            size /= 2;
        }
        self
    }
}

/// Words, and every other character for itself.
fn split(text: &str) -> Vec<String> {
    let mut pieces = Vec::<String>::new();
    let mut word = false;
    for c in text.chars() {
        let part = c.is_ascii_alphanumeric();
        match pieces.last_mut() {
            Some(last) if part && word => last.push(c),
            _ => pieces.push(c.into()),
        }
        word = part;
    }
    pieces
}

fn chapter(pre: &str, head: &str, body: &str) -> String {
    format!(
        "{pre}<html xmlns=\"http://www.w3.org/1999/xhtml\" xmlns:h=\"http://www.w3.org/1999/xhtml\" \
         xmlns:svg=\"http://www.w3.org/2000/svg\" xmlns:xlink=\"http://www.w3.org/1999/xlink\" \
         xmlns:m=\"http://www.w3.org/1998/Math/MathML\"><head><title>t</title>{head}</head>\
         <body><p id=\"start\">x</p>{body}</body></html>"
    )
}

/// The markup of a chapter as an SVG has it: what is of SVG without a prefix, what is of HTML with one.
fn as_svg(markup: &str) -> String {
    let (mut out, mut rest) = (String::new(), markup);
    while let Some(at) = rest.find('<') {
        let end = at + 1 + usize::from(rest[at + 1..].starts_with('/'));
        out.push_str(&rest[..end]);
        rest = &rest[end..];
        let name = rest.split(|c: char| !c.is_ascii_alphanumeric() && c != ':').next().unwrap_or_default();
        match name.strip_prefix("svg:") {
            Some(_) => rest = &rest[4..],
            None if name.is_empty() || name.contains(':') => {}
            None => out.push_str("h:"),
        }
    }
    out + rest
}

/// One of the hostile pages.
fn hostile(random: &mut Random, seeds: &[(&str, &str)]) -> (Kind, String) {
    let (kind, text) = seeds[random.below(seeds.len())];
    let sheet = text.split_once("<style>").and_then(|one| one.1.split_once("</style>")).map(|one| one.0);
    match kind {
        "S" => (Kind::Svg, text.into()),
        "C" => (Kind::Css, text.into()),
        "P" => {
            let mut parts = text.splitn(3, '|').map(str::to_owned);
            let mut part = || parts.next().unwrap_or_default();
            (Kind::Chapter, chapter(&part(), &part(), &part()))
        }
        _ => match (random.below(4), sheet) {
            (0, Some(sheet)) => (Kind::Css, sheet.into()),
            (1, _) => (Kind::Svg, format!("{SVG}{}</svg>", as_svg(text))),
            _ if kind.eq_ignore_ascii_case("h") => (Kind::Chapter, chapter("", text, "")),
            _ => (Kind::Chapter, chapter("", "", text)),
        },
    }
}

/// Elements within elements, with attributes that may or may not suit them.
fn grown(random: &mut Random, depth: usize, svg: bool) -> String {
    let mut out = String::new();
    for _ in 0..=random.below(3) {
        let name = random.one(ELEMENTS);
        // In an SVG, what stands without a prefix is of SVG.
        let name = if svg { name.trim_start_matches("svg:") } else { name };
        out += &format!("<{name}");
        let mut used = Vec::new();
        for _ in 0..random.below(4) {
            let attribute = random.one(ATTRIBUTES);
            if !used.contains(&attribute) {
                out += &format!(" {attribute}=\"{}\"", random.one(VALUES));
                used.push(attribute);
            }
        }
        let mut inside = String::new();
        if name.ends_with("style") {
            inside = sheet(random);
        } else if depth > 0 && random.below(2) == 0 {
            inside = grown(random, depth - 1, svg);
        }
        out += &format!(">{inside}</{name}>");
    }
    out
}

fn sheet(random: &mut Random) -> String {
    (0..1 + random.below(8)).map(|_| random.one(PIECES)).filter(|piece| !piece.contains('<')).collect()
}

/// Something from [`CRAFTED`] or [`TRAPS`].
fn crafted(random: &mut Random) -> (Kind, String) {
    if random.below(2) == 0 {
        let any = |random: &mut Random| char::from_u32(random.below(0x300) as u32).unwrap().to_string();
        let piece = if random.below(3) == 0 { any(random) } else { random.one(PIECES).to_owned() };
        let piece = if random.below(3) == 0 { piece + random.one(PIECES) } else { piece };
        let sheet = random.one(TRAPS).replacen('*', &piece, 1);
        // As a file of its own, or in a page, where it is written in another way.
        let inside = sheet.replace('<', "&lt;");
        return match random.below(4) {
            0 => (Kind::Svg, format!("{SVG}<style>{inside}</style></svg>")),
            1 => (Kind::Chapter, chapter("", &format!("<style>{inside}</style>"), "")),
            2 => {
                let value = inside.replace('"', "&quot;").replace("p{", "").replace('}', "");
                (Kind::Chapter, chapter("", "", &format!("<p style=\"{value}\">x</p>")))
            }
            _ => (Kind::Css, sheet),
        };
    }
    let (around, pieces) = CRAFTED[random.below(CRAFTED.len())];
    let value: String = (0..1 + random.below(8)).map(|_| random.one(pieces)).collect();
    let markup = around.replace('*', &value);
    match random.below(4) {
        0 => (Kind::Svg, format!("{SVG}{}</svg>", as_svg(&markup))),
        _ => (Kind::Chapter, chapter("", "", &markup)),
    }
}

fn made(random: &mut Random, seeds: &[(&str, &str)]) -> Case {
    let way = random.below(12);
    if way > 7 {
        let (kind, text) = crafted(random);
        return Case { kind, pieces: split(&text) };
    }
    let (kind, text) = match way {
        0 => (Kind::Css, sheet(random)),
        1 => (Kind::Svg, format!("{SVG}{}</svg>", grown(random, 2, true))),
        2 | 3 => (Kind::Chapter, chapter("", "", &grown(random, 2, false))),
        _ => hostile(random, seeds),
    };
    let mut pieces = split(&text);
    // A page with nothing outside in it is often allowed; one change more may then bring something in.
    if random.below(3) == 0 {
        pieces.iter_mut().filter(|piece| *piece == "U").for_each(|piece| *piece = "OK".into());
    }
    for _ in 0..random.below(5) {
        let at = random.below(pieces.len());
        let other = random.below(pieces.len());
        match random.below(12) {
            _ if pieces.is_empty() => break,
            0..=4 => pieces.insert(at, random.one(PIECES).into()),
            5 => pieces[at] = random.one(PIECES).into(),
            6 => drop(pieces.remove(at)),
            7 => pieces.swap(at, other),
            8 => pieces.insert(at, pieces[other].clone()),
            9 => pieces[at] = pieces[at].to_ascii_uppercase(),
            10 => {
                // One character written in another way.
                let c = u32::from(pieces[at].chars().next().unwrap());
                let written = if random.below(2) == 0 { format!("&#{c};") } else { format!("\\{c:x} ") };
                pieces[at] = written + &pieces[at].chars().skip(1).collect::<String>();
            }
            _ => {
                let from = at.min(other);
                let part: Vec<_> = pieces[from..at.max(other).min(from + 30)].to_vec();
                let to = random.below(pieces.len());
                pieces.splice(to..to, part);
            }
        }
    }
    Case { kind, pieces }
}

fn seeds() -> Vec<(&'static str, &'static str)> {
    HOSTILE.lines().filter(|line| !line.starts_with('#')).map(|line| line.split_once(' ').unwrap()).collect()
}

#[test]
fn nothing_that_is_allowed_acts() {
    let (cases, seed) = (number("NEFO_FUZZ_CASES", 4000), number("NEFO_FUZZ_SEED", 1));
    // What is allowed, to be opened in browsers: a folder for it.
    let keep = std::env::var_os("NEFO_FUZZ_KEEP");
    let seeds = seeds();
    let (mut allowed, mut found) = (0_u64, Vec::<(String, String)>::new());
    for number in 0..cases {
        let case = made(&mut Random::new(seed << 40 | number), &seeds);
        let book = case.book();
        if !check(&book).refused.is_empty() {
            continue;
        }
        allowed += 1;
        if let Some(folder) = &keep {
            let end = [(Kind::Chapter, "xhtml"), (Kind::Svg, "svg"), (Kind::Css, "css")];
            let end = end.iter().find(|one| one.0 == case.kind).unwrap().1;
            std::fs::write(std::path::Path::new(folder).join(format!("{number}.{end}")), case.text()).unwrap();
        }
        // Enough to look at.
        if found.len() < 40 && !case.acts().is_empty() {
            let less = case.reduced();
            let what = less.acts().join("; ");
            // One of each kind.
            if !found.iter().any(|one| one.1 == what) {
                found.push((format!("{:?} {:?}", less.kind, less.text()), what));
            }
        }
    }
    eprintln!("{cases} books, {allowed} of them allowed");
    assert!(allowed * 20 > cases, "too few are allowed for the test to say something: {allowed} of {cases}");
    let list: String = found.iter().map(|(text, what)| format!("\n{text}\n    {what}")).collect();
    assert!(found.is_empty(), "allowed, but:{list}");
}

/// Damaged files, not only damaged pages: nothing may stop the check or take long.
#[test]
fn nothing_stops_the_check() {
    let (cases, seed) = (number("NEFO_FUZZ_CASES", 4000), number("NEFO_FUZZ_SEED", 1));
    let whole = pack(&good());
    for number in 0..cases {
        let mut random = Random::new(!(seed << 40 | number));
        let mut book;
        if random.below(2) == 0 {
            // Any of the texts of the book, also those that say what is in it.
            let mut files = good();
            let at = 1 + random.below(files.len() - 1);
            let mut pieces = split(&files[at].1);
            for _ in 0..=random.below(6) {
                let (from, to) = (random.below(pieces.len()), random.below(pieces.len()));
                match random.below(4) {
                    _ if pieces.is_empty() => break,
                    0 => pieces.insert(from, random.one(PIECES).into()),
                    1 => pieces.swap(from, to),
                    2 => drop(pieces.drain(from.min(to)..from.max(to).min(from.min(to) + 20))),
                    _ => pieces[from] = pieces[to].repeat(1 + random.below(50)),
                }
            }
            files[at].1 = pieces.concat();
            book = pack(&files);
        } else {
            book = whole.clone();
            for _ in 0..=random.below(6) {
                let (at, to) = (random.below(book.len()), random.below(book.len()));
                match random.below(6) {
                    _ if book.is_empty() => break,
                    0 => book[at] = random.below(256) as u8,
                    1 => book[at] ^= 1 << random.below(8),
                    2 => book.truncate(at.max(1)),
                    3 => book.extend_from_within(at.min(to)..at.max(to)),
                    // In a length or a place, mostly near the end.
                    4 => {
                        let at = (book.len() - 1).saturating_sub(random.below(700));
                        book[at] = [0, 1, 0x7f, 0x80, 0xff][random.below(5)];
                    }
                    _ => drop(book.drain(at.min(to)..at.max(to).min(at.min(to) + 64))),
                }
            }
        }
        let start = Instant::now();
        let refused = !check(&book).refused.is_empty();
        assert_eq!(Book::open(&book, EXIT).is_err(), refused, "case {number}");
        assert!(start.elapsed() < LONG, "case {number}: {:?}", start.elapsed());
    }
}

/// The tests above are worth something only if the other parsers see what the hostile pages do.
#[test]
fn the_hostile_pages_are_seen() {
    for (kind, text) in seeds() {
        let page = match kind {
            "H" | "h" => chapter("", text, ""),
            "B" | "b" => chapter("", "", text),
            _ => continue,
        };
        let case = Case { kind: Kind::Chapter, pieces: split(&page) };
        let quiet = kind.starts_with(|c: char| c.is_ascii_lowercase());
        assert_eq!(browser::acts(case.kind, &case.text()).is_empty(), quiet, "{text}");
    }
}
