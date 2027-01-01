// SPDX-License-Identifier: AGPL-3.0-or-later
//! Books made to get past the profile, or to stop the program that checks them; and good books that look like it.

use std::time::{Duration, Instant};

use common::{CSS, changed, edited, good, pack};
use neforgeso_epub::{Report, Rule, check};

mod common;

const EVIL: &str = "https://example.org/x";
const SHEET: &str = "p { color: red }";
const MARK: &str = "<!-- MARK -->";

/// Refused for `rule`, by a message with `said` in it.
#[track_caller]
fn refused(report: &Report, rule: Rule, said: &str, what: &str) {
    let found = report.refused.iter().any(|one| one.rule == rule && one.what.contains(said));
    assert!(found, "{what}\nshould be refused by {rule:?} for {said:?}: {:#?}", report.refused);
}

#[track_caller]
fn kept(report: &Report, what: &str) {
    assert_eq!(report.refused, [], "{what}");
}

fn sheet(css: &str) -> Report {
    changed("style.css", SHEET, css)
}

fn chapter(body: &str) -> Report {
    changed("one b.xhtml", MARK, body)
}

fn u16_at(bytes: &[u8], at: usize) -> usize {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()).into()
}

fn u32_at(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

fn put(bytes: &mut [u8], at: usize, value: usize) {
    bytes[at..at + 4].copy_from_slice(&u32::try_from(value).unwrap().to_le_bytes());
}

/// A file in an archive: its entry in the directory, and its header with all that follows up to the next one.
#[derive(Clone)]
struct Part {
    entry: Vec<u8>,
    local: Vec<u8>,
}

fn parts(book: &[u8]) -> Vec<Part> {
    let end = book.len() - 22;
    let directory = u32_at(book, end + 16);
    let (mut at, mut parts) = (directory, Vec::<Part>::new());
    let mut starts = Vec::new();
    while at < end {
        let length = 46 + u16_at(book, at + 28) + u16_at(book, at + 30) + u16_at(book, at + 32);
        starts.push(u32_at(book, at + 42));
        parts.push(Part { entry: book[at..at + length].to_vec(), local: Vec::new() });
        at += length;
    }
    starts.push(directory);
    parts.iter_mut().zip(starts.windows(2)).for_each(|(part, place)| part.local = book[place[0]..place[1]].to_vec());
    parts
}

/// An archive of these files, with everything counted right.
fn join(parts: &[Part]) -> Vec<u8> {
    let (mut out, mut directory) = (Vec::new(), Vec::new());
    for part in parts {
        let mut entry = part.entry.clone();
        put(&mut entry, 42, out.len());
        out.extend(&part.local);
        directory.extend(entry);
    }
    finish(out, &directory, parts.len())
}

fn finish(mut out: Vec<u8>, directory: &[u8], count: usize) -> Vec<u8> {
    let at = out.len();
    out.extend(directory);
    let mut end = b"PK\x05\x06\0\0\0\0".to_vec();
    end.extend([u16::try_from(count).unwrap().to_le_bytes(); 2].concat());
    end.extend([0; 10]);
    put(&mut end, 12, directory.len());
    put(&mut end, 16, at);
    out.extend(end);
    out
}

fn part<'a>(parts: &'a mut [Part], name: &str) -> &'a mut Part {
    parts.iter_mut().find(|part| part.entry[46..].starts_with(name.as_bytes())).unwrap()
}

/// An extra field at a file's entry in the directory and, if `local`, also at the file.
fn extra(part: &mut Part, field: &[u8], local: bool) {
    let name = u16_at(&part.entry, 28);
    part.entry[30..32].copy_from_slice(&(field.len() as u16).to_le_bytes());
    part.entry.splice(46 + name..46 + name, field.iter().copied());
    if local {
        part.local[28..30].copy_from_slice(&(field.len() as u16).to_le_bytes());
        part.local.splice(30 + name..30 + name, field.iter().copied());
    }
}

#[test]
fn a_second_book_in_the_archive() {
    let fine = pack(&good());
    let evil = edited(&[("one b.xhtml", MARK, "<script>x()</script>")], &[]);
    let end = |book: &[u8]| book.len() - 22;
    let directory = |book: &[u8]| u32_at(book, end(book) + 16);
    kept(&check(&join(&parts(&fine))), "taken apart and joined");

    // Two directories: one by its place, one by its size.
    let mut out = [&fine[..directory(&fine)], &evil[..directory(&evil)]].concat();
    let place = out.len();
    out.extend(&fine[directory(&fine)..end(&fine)]);
    let second = evil[directory(&evil)..end(&evil)].to_vec();
    let mut out = finish(out, &second, parts(&fine).len());
    let at = end(&out) + 16;
    put(&mut out, at, place);
    refused(&check(&out), Rule::Archive, "does not end where its end record begins", "two directories");

    // More in the directory than is counted.
    let mut all = parts(&fine);
    all.push(part(&mut parts(&evil), "OPS/text/one b.xhtml").clone());
    let mut out = join(&all);
    let at = end(&out);
    out[at + 8] -= 1;
    out[at + 10] -= 1;
    refused(&check(&out), Rule::Archive, "more in it than the end record counts", "beyond the count");
    out[at + 8] += 1;
    refused(&check(&out), Rule::Archive, "several parts", "two counts");

    // Between the files, before them and behind them.
    let mut all = parts(&fine);
    all[2].local.extend(b"PK\x03\x04 something");
    refused(&check(&join(&all)), Rule::Archive, "gap", "a gap");
    all = parts(&fine);
    all.last_mut().unwrap().local.push(0);
    refused(&check(&join(&all)), Rule::Archive, "before its directory", "a gap at the end");
    // Two entries for one file.
    let mut all = parts(&fine);
    let mut twice = part(&mut all, "OPS/style.css").clone();
    twice.local.clear();
    let at = all.len() - 1;
    all.insert(at, twice);
    assert!(!check(&join(&all)).refused.is_empty());

    // Some programs look for ZIP64 in front of the end record, whatever that says; a comment can hold it.
    let mut all = parts(&fine);
    let last = &mut all.last_mut().unwrap().entry;
    last[32] = 20;
    last.extend(b"PK\x06\x07");
    last.extend([0; 16]);
    refused(&check(&join(&all)), Rule::Archive, "ZIP64", "a locator in a comment");
}

#[test]
fn headers_that_disagree() {
    let with = |change: &dyn Fn(&mut Part)| {
        let mut all = parts(&pack(&good()));
        change(part(&mut all, "OPS/style.css"));
        check(&join(&all))
    };
    for (what, at) in [("flags", 6), ("method", 8), ("CRC", 14), ("packed size", 18), ("size", 22)] {
        refused(&with(&|part| part.local[at] ^= 2), Rule::Archive, "two things about OPS/style.css", what);
    }
    let both = |bits: u8| {
        move |part: &mut Part| {
            part.local[6] |= bits;
            part.entry[8] |= bits;
        }
    };
    refused(&with(&both(1)), Rule::Archive, "encrypted", "encrypted");
    refused(&with(&both(1 << 6)), Rule::Archive, "flags", "strong encryption");

    // Sizes after the file, with and without a signature.
    for signed in [true, false] {
        let follows = |wrong: u8| {
            with(&|part| {
                both(8)(part);
                let mut sums = part.entry[16..28].to_vec();
                sums[0] ^= wrong;
                part.local[14..26].fill(0);
                part.local.extend(if signed { b"PK\x07\x08".as_slice() } else { b"" });
                part.local.extend(sums);
            })
        };
        kept(&follows(0), "sizes after the file");
        refused(&follows(1), Rule::Archive, "after the file", "other sizes after the file");
    }

    // Info-ZIP's Unicode Path.
    let mut field = vec![0x75, 0x70, 18, 0, 1, 0, 0, 0, 0];
    field.extend(b"OPS/other.css");
    refused(&with(&|part| extra(part, &field, false)), Rule::Archive, "second name", "in the directory");
    refused(&with(&|part| extra(part, &field, true)), Rule::Archive, "second name", "in both");
    // A time stamp does no harm.
    kept(&with(&|part| extra(part, b"UT\x05\0\x01\0\0\0\0", true)), "a time stamp");
}

#[test]
fn names_in_the_archive() {
    // kernoid's writer refuses such names itself.
    let renamed = |to: &[u8; 8]| {
        let mut book = edited(&[], &[("aaaaaaaa", "")]);
        for at in 0..book.len() - 8 {
            if book[at..].starts_with(b"aaaaaaaa") {
                book[at..at + 8].copy_from_slice(to);
            }
        }
        check(&book)
    };
    refused(&renamed(b"../../x/"), Rule::Archive, "ends with a dot", "a folder outside");
    refused(&renamed(b"OPS/a:b/"), Rule::Archive, "not allowed", "a folder with a colon");
    refused(&renamed(b"ops/TEXT"), Rule::Files, "does not list", "a file, not a folder");
    kept(&renamed(b"OPS/abc/"), "an empty folder");
    // ESC could change what a terminal shows.
    let report = renamed(b"OPS/\x1b[1m");
    assert!(report.refused.iter().all(|one| !one.to_string().contains('\u{1b}')), "{report:?}");

    let long = format!("OPS/{}/x.css", ["d"; 512].join("/"));
    refused(&check(&edited(&[], &[(&long, "")])), Rule::Archive, "too long", "a long path");

    let mut book = good();
    book[0].1.push_str("XYZ");
    refused(&check(&pack(&book)), Rule::Archive, "`mimetype`", "more in `mimetype`");

    let mut book = pack(&good());
    let end = book.len() - 22;
    book[end + 20] = 1;
    book.push(b'x');
    refused(&check(&book), Rule::Archive, "a comment at its end", "a comment");
    refused(&check(&[pack(&good()), vec![0]].concat()), Rule::Archive, "something follows it", "a byte more");
}

#[test]
fn style_sheets_that_hide_an_address() {
    for css in [
        "p{color:#url(#\")\");background:url(U);content:\"\"}",
        "p{background:u\\72\r\nl(U)}",
        "p{background:u\\72\rl(U)}",
        "p{background:u\\72\u{c}l(U)}",
        "p{content:\"\r;background:url(U);x:\"}",
        "p{content:\"\u{c};background:url(U);x:\"}",
        "p{content:\"a\\\r\nb\";background:url(U)}",
        "p{content:\"a\\\u{c}b\";background:url(U)}",
        "p{color:\0url(#\")\");background:url(U);content:\"\"}",
        "p{color:u\\\nrl(#\")\");background:url(U);content:\"\"}",
        "p{color:\u{a0}url(#\")\" \";background:url(U);content:\"\"}",
        "p{color:\u{a0}url(U)}",
        "p{margin:1.url(U)}",
        "p{margin:1e3url(#\")\");background:url(U);content:\"\"}",
        "<!--url(U)",
        "-->@import 'U';",
        "@namespace \"\r;@import url(U);\"",
        "@layer (;) x; @import 'U';",
        "p{background:image(@namespace x 'U')}",
        "@import/**/'U'",
        "p{background:image-set(['U'] 1x)}",
        "p{--x:image-set('U' 1x)}",
        "p{background:uRl(  'U')}",
    ] {
        let css = css.replace('U', EVIL);
        refused(&sheet(&css), Rule::Local, "from outside the book", &css);
    }
    for css in [
        "p{--x:'U';background:image-set(var(--x) 1x)}",
        "p{--x:'U';background:src(var(--x))}",
        "p{background:-webkit-image-set(calc(var(--x)) 1x)}",
        "p{background:image-set(env(x) 1x, attr(title) 2x)}",
        "p{background:image-set(if(else: 'x') 1x)}",
        "@property --x{syntax:'*';inherits:false;initial-value:'U'} p{background:image-set(--f('U') 1x)}",
        "p{background:url(x y.png)}",
    ] {
        refused(&sheet(&css.replace('U', EVIL)), Rule::Local, "", css);
    }
    // Browsers look for `@import` at the beginning before they read strings.
    for css in [
        "@charsetx\"';@import 'U';",
        "@x{;@import 'U';}",
        "@import U;",
        "@import U screen;",
        "@import \\\\example.org/x;",
        "@x; @IMPORT U",
        "@x\"';@import 'U';",
        " /* x */ @x \";@import url(U) screen;\"",
        "@\"@import 'U';\"",
        "/x@import 'U'",
        "@x /*;@import 'U';*/;",
    ] {
        let css = css.replace('U', EVIL);
        refused(&changed("style.css", CSS, &css), Rule::Local, "from outside the book", &css);
    }
    // Only the first mark at the beginning of the file is none of its text.
    let css = format!("\u{feff}\u{feff}url(#/*)\"*/){{}}p{{background:url({EVIL})}}/*\"");
    refused(&changed("style.css", CSS, &css), Rule::Local, "from outside the book", &css);
    let attribute = format!("<p style=\"--x:'{EVIL}';background:image-set(var(--x) 1x)\">x</p>");
    refused(&chapter(&attribute), Rule::Local, "`var()`", &attribute);
    refused(&sheet("@charset \"shift_jis\";"), Rule::Xml, "not UTF-8", "an encoding");
    refused(&sheet(&" ".repeat((16 << 20) + 1)), Rule::Files, "larger than 16 MiB", "a large one");
}

#[test]
fn style_sheets_that_do_no_harm() {
    for css in [
        // With the ends of lines of Windows.
        "@charset \"UTF-8\";\r\n@namespace epub \"http://www.idpf.org/2007/ops\";\r\np {\r\n  content: \"a\\\r\nb\";\r\n}\r\n",
        "p { color: var(--x, red); --x: 'https://example.org' }",
        "p { background: image-set('tree.svg' type('image/svg+xml') 1x, linear-gradient(red, blue) 2x) }",
        "p { color: red;\u{a0}}",
        "p::before { content: '\u{201e}\u{a0}url(https://example.org)' }",
        "@font-face { src: local('A'), url(data:font/woff2;base64,AA==) format('woff2') }",
        "@import url(style.css) screen;",
        "/* @import 'https://example.org'; */ @import 'style.css'; /* ; @import 'https://example.org'; */",
        "p { content: \";@import 'https://example.org';\" }",
        "\u{feff}p { }",
        "\u{feff}\u{feff}p { }",
    ] {
        kept(&sheet(css), css);
    }
    let report = sheet("\r\n\r\np { background: url(https://example.org) }");
    assert_eq!(report.refused[0].line, Some(4), "the first line is `@namespace`");
    let report = chapter("<style>\n\np { background: url(https://example.org) }</style>");
    assert_eq!(report.refused[0].line, Some(9));
}

#[test]
fn elements_inside_style() {
    for body in [
        "<style>@import 'U';<style></style></style>",
        "<style><b>/*</b>@import 'U';<b>*/</b></style>",
        "<style><b/>@import 'U';</style>",
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><style>/*<a>*/@import 'U';/*</a>*/</style></svg>",
    ] {
        refused(&chapter(&body.replace('U', EVIL)), Rule::Xml, "inside `<style>`", body);
    }
    let svg = "<style><g/></style>";
    refused(&changed("tree.svg", MARK, svg), Rule::Xml, "inside `<style>`", svg);
}

/// The parts of an MP4 are sizes, kinds and contents.
#[test]
fn sounds_that_lead_elsewhere() {
    let part = |kind: &str, content: &str| {
        let size = u8::try_from(content.len() + 8).unwrap();
        format!("\0\0\0{}{kind}{content}", char::from(size))
    };
    let start = part("ftyp", "M4A \0\0\0\0M4A ");
    let sound = |rest: &str| {
        let item = "<item id=\"z\" href=\"z.m4a\" media-type=\"audio/mp4\"/></manifest>";
        check(&edited(&[("book.opf", "</manifest>", item)], &[("OPS/z.m4a", &format!("{start}{rest}"))]))
    };
    let reference = part("rmra", &part("rmda", &part("rdrf", &format!("\0\0\0\0url \0\0\0\x16{EVIL}\0"))));
    let data = |entry: &str| part("moov", &part("dref", &format!("\0\0\0\0\0\0\0\x01{entry}")));
    for (what, rest) in [
        ("a reference", part("moov", &reference)),
        ("a reference further on", part("free", "x") + &part("moov", &reference)),
        ("a part cut short", part("moov", &reference).replacen("\0\0\0", "\0\0\x01", 1)),
        ("a long size", format!("\0\0\0\x01moov\0\0\0\0\0\0\0\x7f{reference}")),
        ("up to the end", format!("\0\0\0\0moov{reference}")),
        ("a packed part", part("moov", &part("cmov", "x"))),
        ("data elsewhere", data(&part("url ", &format!("\0\0\0\0{EVIL}\0")))),
        ("no such data", data("")),
        ("no size", format!("\0\0\0\x07mdat{}", part("moov", &reference))),
        ("something behind it", "x".into()),
    ] {
        refused(&sound(&rest), Rule::Files, "in another file", what);
    }
    for (what, rest) in [
        ("data in the file", data(&part("url ", "\0\0\0\x01"))),
        ("a sound that looks like it", part("mdat", &reference)),
        ("zeros at the end", part("mdat", "x") + "\0\0\0"),
        ("cut short", "\0\0\0\x7fmdatx".into()),
    ] {
        kept(&sound(&rest), what);
    }
}

/// Text that is nothing in XML and something in HTML.
#[test]
fn chapters_read_as_html() {
    let evil = |body: &str| body.replace("EVIL", "<script>x()</script>").replace('U', EVIL);
    for (body, said) in [
        ("<!-->EVIL-->", "a comment that begins"),
        ("<!--->EVIL-->", "a comment that begins"),
        ("<p><![CDATA[>EVIL]]></p>", "a CDATA section"),
        ("<?x >EVIL?>", "a processing instruction with `>`"),
        ("<style><!-- @import 'U'; --></style>", "a comment inside"),
        ("<style><?x @import 'U'; ?></style>", "a processing instruction inside"),
        ("<style><![CDATA[</style>EVIL]]></style>", "a CDATA section"),
        ("<title><!--</title>EVIL--></title>", "a comment inside"),
        ("<title><![CDATA[</title>EVIL]]></title>", "a CDATA section"),
        ("<noscript><p><!--</noscript>EVIL--></p></noscript>", "a comment inside"),
        ("<style/><p>@import 'U';</p>", "not closed in HTML"),
        ("<title/><!--</title>EVIL-->", "not closed in HTML"),
        ("<link REL=\"stylesheet\" href=\"../style.css\"/>", "lower case"),
        ("<P>x</P>", "lower case"),
        (
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><image xmlns=\"http://www.w3.org/1998/Math/MathML\" href=\"U\"/></svg>",
            "HTML reads it in",
        ),
        (
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><rect xmlns=\"http://www.w3.org/1999/xhtml\" fill=\"url(U)\"/></svg>",
            "HTML reads it in",
        ),
        ("<p xmlns=\"\">x</p>", "HTML reads it in"),
        ("<meta charset=\"shift_jis\"/>", "encoding"),
        ("<meta http-equiv=\"Content-Type\" content=\"text/html; charset=big5\"/>", "encoding"),
        ("<meta http-equiv=\"Content-Type\" content=\"text/html; charsetutf-8;charset=big5\"/>", "encoding"),
    ] {
        refused(&chapter(&evil(body)), Rule::Xml, said, body);
    }
    for (body, rule) in [
        // An entity, a CDATA section and the end of a line are other characters in HTML.
        ("<style>p{content:&quot;}@import 'U';&quot;}</style>", Rule::Local),
        ("<style>p{b:\\<![CDATA[\"\"; c:url(U); d:\"\"]]>}</style>", Rule::Local),
        ("<p style=\"content:'\n;background:url(U);x:'\">x</p>", Rule::Local),
        ("<p style=\"color:\\\nurl(U)\">x</p>", Rule::Local),
        ("<link rel=\"stylesheet\" REL=\"license\" href=\"U\"/>", Rule::Local),
        ("<x xmlns=\"urn:x\" fill=\"url(U)\"/>", Rule::Local),
        ("<form xmlns=\"urn:x\"/>", Rule::Passive),
        ("<t:p xmlns:t=\"urn:x\" onclick=\"x()\"/>", Rule::Passive),
        ("<xmp>x</xmp>", Rule::Passive),
        ("<noframes>x</noframes>", Rule::Passive),
        ("<math xmlns=\"http://www.w3.org/1998/Math/MathML\"><td background=\"U\"/></math>", Rule::Local),
    ] {
        refused(&chapter(&evil(body)), rule, "", body);
    }
    for body in [
        "<!-- a > b, <b>old</b> -->",
        "<p><![CDATA[a & b]]></p>",
        "<style>/*<![CDATA[*/ p > a { color: red } /*]]>*/</style>",
        "<style>p &gt; a { color: red }</style>",
        "<p data-AmznRemoved=\"x\">x</p>",
        "<p style=\"color: red;\n  font-family: 'A B'\">x</p>",
        "<meta http-equiv=\"Content-Type\" content=\"text/html; charset=UTF-8\"/>",
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 1 1\"><title>x</title><foreignObject>\
         <p xmlns=\"http://www.w3.org/1999/xhtml\">x</p></foreignObject><clipPath id=\"c\"/></svg>",
        "<math xmlns=\"http://www.w3.org/1998/Math/MathML\"><semantics><mi>x</mi>\
         <annotation-xml encoding=\"MathML-Content\"><ci>x</ci></annotation-xml></semantics></math>",
        "<s:svg xmlns:s=\"http://www.w3.org/2000/svg\"><s:rect/></s:svg>",
    ] {
        kept(&chapter(body), body);
    }
}

#[test]
fn files_that_are_something_else() {
    let html = "<html xmlns=\"http://www.w3.org/1999/xhtml\"><script>x()</script></html>";
    let png = "@import 'https://example.org/x';";
    for (name, media, content, body, said) in [
        ("z.css", "image/png", png, "<link rel=\"stylesheet\" href=\"../z.css\"/>", "has to end with png"),
        ("z.png", "image/png", png, "<link rel=\"stylesheet\" href=\"../z.png\"/>", "its content is not"),
        ("z.png", "image/png", png, "<link rel=\"stylesheet\" href=\"../z.png\"/>", "but is none"),
        ("z.xhtml", "image/png", html, "<a href=\"../z.xhtml\">x</a>", "has to end with png"),
        ("z.xhtml", "application/x-dtbncx+xml", html, "", "has to end with ncx"),
        ("z.ncx", "application/x-dtbncx+xml", html, "<a href=\"../z.ncx\">x</a>", "packing of the book"),
        ("z.html", "text/css", html, "", "has to end with css"),
        ("z.css", "text/css", "", "<a href=\"../z.css\">x</a>", "nothing to look at"),
        ("z.ttf", "font/ttf", html, "", "obfuscated"),
        ("z.mp3", "audio/mpeg", html, "", "its content is not"),
    ] {
        let item = format!("<item id=\"z\" href=\"{name}\" media-type=\"{media}\"/></manifest>");
        let changes = [("book.opf", "</manifest>", item.as_str()), ("one b.xhtml", MARK, body)];
        let report = check(&edited(&changes, &[(&format!("OPS/{name}"), content)]));
        refused(&report, Rule::Files, said, &format!("{name} as {media}"));
    }
    for to in ["../book.opf", "../../mimetype", "../../META-INF/container.xml"] {
        refused(&chapter(&format!("<a href=\"{to}\">x</a>")), Rule::Files, "packing of the book", to);
    }
    let item = "<item id=\"z\" href=\"z.GIF\" media-type=\"image/gif\"/></manifest>";
    let changes = [("book.opf", "</manifest>", item), ("one b.xhtml", MARK, "<a href=\"../z.GIF\">large</a>")];
    kept(&check(&edited(&changes, &[("OPS/z.GIF", "GIF89a")])), "a link to a picture");
}

#[test]
fn what_other_programs_act_on() {
    for (body, rule) in [
        ("<link rel=\"compression-dictionary\" href=\"U\"/>", Rule::Local),
        ("<link rel=\"next\" href=\"U\"/>", Rule::Local),
        ("<link rel=\"license whatever\" href=\"U\"/>", Rule::Local),
        ("<img alt=\"\" src=\"../tree.svg\" attributionsrc=\"U\"/>", Rule::Local),
        ("<img alt=\"\" src=\"../tree.svg\" lowsrc=\"U\"/>", Rule::Local),
        ("<meta http-equiv=\"Link\" content=\"&lt;U>; rel=stylesheet\"/>", Rule::Local),
        ("<svg xmlns=\"http://www.w3.org/2000/svg\"><use href=\"data:image/svg+xml,x#x\"/></svg>", Rule::Local),
        (
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><handler type=\"application/ecmascript\">x()</handler></svg>",
            Rule::Passive,
        ),
    ] {
        refused(&chapter(&body.replace('U', EVIL)), rule, "", body);
    }
    for rel in ["license", "author", "prev", "canonical", "dcterms:rights", "schema.DC"] {
        kept(&chapter(&format!("<link rel=\"{rel}\" href=\"{EVIL}\"/>")), rel);
    }
}

/// Players go by what is in a sound, and load what a list in it names, whatever its type says.
#[test]
fn sounds_that_are_no_files_of_sound() {
    let list = "data:audio/mpeg;base64,I0VYVE0zVQpodHRwczovL2V4YW1wbGUub3JnL3gK";
    for body in [
        format!("<audio src=\"{list}\"/>"),
        format!("<audio><source src=\"{}\"/></audio>", list.replace("audio/mpeg", "image/png")),
        format!("<x:audio xmlns:x=\"http://www.w3.org/1999/xhtml\" src=\"{}\"/>", list.replace("mpeg", "mpegurl")),
        format!("<style>p {{ background: url({list}) }}</style>"),
    ] {
        refused(&chapter(&body), Rule::Local, "is written into the address", &body);
    }
    // Nor a file that says it is something else.
    refused(&chapter("<audio src=\"../style.css\"/>"), Rule::Files, "but is none", "a style sheet as a sound");
    let item = "<item id=\"z\" href=\"z.mp3\" media-type=\"audio/mpeg\"/></manifest>";
    let changes = [("book.opf", "</manifest>", item), ("one b.xhtml", MARK, "<audio src=\"../z.mp3\"/>")];
    kept(&check(&edited(&changes, &[("OPS/z.mp3", "ID3")])), "a sound");
}

/// What only an SVG may have, as no program reads it as HTML.
#[test]
fn pictures_that_are_pages() {
    for (svg, rule) in [
        (
            "<h:link xmlns:h=\"http://www.w3.org/1999/xhtml\" REL=\"license\" rel=\"preconnect\" href=\"U\"/>",
            Rule::Local,
        ),
        ("<h:link xmlns:h=\"http://www.w3.org/1999/xhtml\" rel=\"icon\" REL=\"license\" href=\"U\"/>", Rule::Local),
        ("<style>@imp<?x?>ort 'U';</style>", Rule::Xml),
        ("<style>rect { fill: url<?x?>(U) }</style>", Rule::Xml),
    ] {
        refused(&changed("tree.svg", MARK, &svg.replace('U', EVIL)), rule, "", svg);
    }
}

#[test]
fn uses_that_show_others() {
    let svg = |body: &str| changed("tree.svg", MARK, body);
    let page = |body: &str| chapter(&format!("<svg xmlns=\"http://www.w3.org/2000/svg\">{body}</svg>"));
    for body in [
        // Before and after it, by either attribute, by its own id, and in a circle.
        "<g id=\"a\"><use href=\"#b\"/></g><rect id=\"b\"/><use href=\"#a\"/>",
        "<use href=\"#a\"/><g id=\"a\"><g><use href=\"#b\"/></g></g><rect id=\"b\"/>",
        "<use xmlns:x=\"http://www.w3.org/1999/xlink\" x:href=\"#a\"/><use id=\"a\" href=\"#b\"/><rect id=\"b\"/>",
        "<g id=\"a\"><use href=\"#a\"/></g>",
        "<symbol id=\"&#228; b\"><use href=\"#b\"/></symbol><rect id=\"b\"/><use href=\"#%C3%A4%20b\"/>",
        // The second of two with one id, and one beside another that is in more elements.
        "<g id=\"a\"/><g id=\"a\"><use href=\"#b\"/></g><rect id=\"b\"/><use href=\"#a\"/>",
        "<g id=\"c\"><g id=\"a\"><use href=\"#b\"/></g><use href=\"#b\"/></g><rect id=\"b\"/><use href=\"#c\"/>",
        "<g id=\"c\"><use href=\"#b\"/><g id=\"a\"><use href=\"#b\"/></g></g><rect id=\"b\"/><use href=\"#a\"/>",
    ] {
        refused(&svg(body), Rule::Passive, "another `<use>`", body);
        refused(&page(body), Rule::Passive, "another `<use>`", body);
    }
    // In another file, whole or by another way to name a place.
    for place in ["", "#a", "#xpointer(id('a'))"] {
        let show = format!("<svg xmlns=\"http://www.w3.org/2000/svg\"><use href=\"../tree.svg{place}\"/></svg>");
        let tree = "<g id=\"a\"><use href=\"#c\"/></g><rect id=\"c\"/>";
        let book = edited(&[("tree.svg", MARK, &tree), ("one b.xhtml", MARK, &show)], &[]);
        refused(&check(&book), Rule::Passive, "another `<use>`", place);
    }
    for body in [
        "<symbol id=\"a\"><rect/></symbol><use href=\"#a\"/><use href=\"#a\" x=\"5\"/>",
        "<g id=\"c\"><rect id=\"a\"/><use href=\"#a\"/></g><use href=\"#a\"/>",
    ] {
        kept(&svg(body), body);
        kept(&page(body), body);
    }
    // Deep and many: every place is noted once.
    let (open, shut) = ("<g id=\"a\">".repeat(100), "</g>".repeat(100));
    let deep = format!("{open}{}{shut}", "<use href=\"#b\"/>".repeat(200_000));
    let start = Instant::now();
    refused(&svg(&(deep + "<use href=\"#a\"/>")), Rule::Passive, "another `<use>`", "deep and many");
    assert!(start.elapsed() < Duration::from_secs(20), "{:?}", start.elapsed());
}

#[test]
fn what_is_no_xml() {
    for body in ["<?1 x?>", "<?x \u{1}?>", "<?x+y?>", "<?x"] {
        refused(&chapter(body), Rule::Xml, "", body);
    }
    let doctype = changed("one b.xhtml", "<!DOCTYPE html>", "<!DOCTYPE html\u{a0}>");
    refused(&doctype, Rule::Xml, "document type", "a no-break space");
}

#[test]
fn the_package() {
    let spine = "<spine><itemref idref=\"one\"/></spine>";
    let entry = "<ol><li><a href=\"text/one%20b.xhtml#start\">Eins</a></li></ol>";
    let identifier = "<dc:identifier id=\"id\">urn:x:1</dc:identifier>";
    for (file, from, to, said) in [
        ("book.opf", spine, "<spine xmlns=\"urn:x\"><itemref idref=\"one\"/></spine>", "`<spine>` 0 times"),
        ("book.opf", spine, "<spine><itemref idref=\"one\"/></spine><spine/>", "`<spine>` 2 times"),
        ("book.opf", "</manifest>", "</manifest><manifest/>", "`<manifest>` 2 times"),
        ("book.opf", "</metadata>", "</metadata><metadata/>", "`<metadata>` 2 times"),
        ("book.opf", "</spine>", "<itemref xmlns=\"urn:x\" idref=\"nav\"/></spine>", "not in that of the package"),
        ("container.xml", "<rootfile ", "<rootfile xmlns=\"urn:x\" ", "another place or namespace"),
        ("book.opf", "2026-01-01T00:00:00Z", "gestern", "not like"),
        ("book.opf", "2026-01-01T00:00:00Z", "2026-13-01T00:00:00Z", "not like"),
        ("book.opf", identifier, "<dc:identifier id=\"id\"/><dc:identifier>y</dc:identifier>", "names no identifier"),
        ("nav.xhtml", entry, "", "no entry"),
        ("nav.xhtml", "http://www.idpf.org/2007/ops", "urn:x", "it has no `<nav"),
    ] {
        refused(&changed(file, from, to), Rule::Package, said, to);
    }
    let prefix = [("nav.xhtml", "xmlns:epub", "xmlns:e"), ("nav.xhtml", "epub:type", "e:type")];
    kept(&check(&edited(&prefix, &[])), "another prefix for `epub:type`");
}

#[test]
fn good_books_that_look_bad() {
    let old =
        "<math xmlns=\"http://www.w3.org/1998/Math/MathML\"><mstyle background=\"yellow\"><mi>x</mi></mstyle></math>";
    kept(&chapter(old), old);
    let foreign = "<metadata><t:form xmlns:t=\"http://www.tei-c.org/ns/1.0\"><t:object href=\"https://example.org\"/>\
                   </t:form></metadata>";
    kept(&chapter(&format!("<svg xmlns=\"http://www.w3.org/2000/svg\">{foreign}</svg>")), foreign);
    // An SVG of its own is never read as HTML.
    let foreign = "<metadata><form xmlns=\"http://www.tei-c.org/ns/1.0\"/></metadata>";
    kept(&changed("tree.svg", MARK, foreign), foreign);
    let font = sheet("@font-face { src: url(data:application/octet-stream;base64,AA==) }");
    refused(&font, Rule::Local, "neither picture nor font", "a font without its type");
}

/// Each of these took a time or memory that grew with the square of its size. The bounds are far above what is needed now.
#[test]
fn small_books_that_take_long() {
    let quick = |what: &str, book: &[u8]| {
        let start = Instant::now();
        let report = check(book);
        assert!(start.elapsed() < Duration::from_secs(20), "{what}: {:?}", start.elapsed());
        report
    };
    let css = |css: &str| edited(&[("style.css", SHEET, css)], &[]);
    let body = |body: &str| edited(&[("one b.xhtml", MARK, body)], &[]);
    kept(&quick("lines", &css(&"url(#)\n".repeat(200_000))), "lines");
    quick("open brackets", &css(&("(".repeat(500_000) + &"''".repeat(500_000))));
    quick("open functions", &css(&"image-set(".repeat(100_000)));
    quick("no end of a comment", &css(&"/*".repeat(500_000)));
    quick("unclosed strings", &css(&"'\n".repeat(500_000)));
    kept(&quick("links", &body(&"<a href=\"#start\"/>".repeat(50_000))), "links");
    quick("CDATA without an end", &body(&"<![CDATA[".repeat(100_000)));

    // The parser would copy it for each element and attribute.
    let long = "u".repeat(300);
    for body in [
        format!("<x xmlns=\"{long}\"/>"),
        format!("<p:x xmlns:p = '{long}'/>"),
        format!("<x a=\">\" xmlns:p=\"{long}\"/>"),
    ] {
        refused(&chapter(&body), Rule::Xml, "longer than 256 bytes", &body);
    }
    // Text from the book is cut in messages.
    let report = changed("book.opf", "text/css", &"x".repeat(100_000));
    assert!(report.refused.iter().all(|one| one.what.chars().count() <= 1024));
}
