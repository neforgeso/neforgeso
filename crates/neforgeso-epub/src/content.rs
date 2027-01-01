// SPDX-License-Identifier: AGPL-3.0-or-later
//! Rules 4, 5 and 6 inside the documents: links lead somewhere, nothing runs, nothing is loaded from elsewhere. Also what
//! of rule 7 keeps a chapter the same whether it is read as XML or as HTML.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};

use kernoid_codec::percent;
use kernoid_markup::xml::{Event, Tag, Text};

use crate::{
    Files, Report, Rule,
    css::{self, Found},
    package::{Kind, OPS, Package, is_language},
    xml,
};

const XHTML: &str = "http://www.w3.org/1999/xhtml";
const SVG: &str = "http://www.w3.org/2000/svg";
const MATHML: &str = "http://www.w3.org/1998/Math/MathML";
const SMIL: &str = "http://www.w3.org/ns/SMIL";

/// The largest style sheet that is read.
const MAX_SHEET: usize = 16 << 20;
/// How much memory the places in the book and the links to them may take; with more, they are not compared.
const MAX_PLACES: usize = 256 << 20;

/// Elements that run something, embed something foreign, send something or change where addresses lead; and old ones that
/// HTML reads as mere text, so that it goes on somewhere else than XML.
const ACTIVE: &[&str] = &[
    "applet",
    "base",
    "button",
    "canvas",
    "embed",
    "fencedframe",
    "form",
    "frame",
    "frameset",
    "handler",
    "iframe",
    "input",
    "listener",
    "noembed",
    "noframes",
    "object",
    "plaintext",
    "portal",
    "script",
    "select",
    "textarea",
    "video",
    "xmp",
];

/// Elements whose content HTML reads as mere text, at least at times: markup in it is none there.
const TEXT: &[&str] = &["noscript", "style", "title"];

/// What a `<link>` may say without anything being loaded: words of HTML, of its older versions and of the web's common
/// use. `next` and `search` are not among them, as browsers have fetched those.
const SAYING: &[&str] = &[
    "alternate",
    "appendix",
    "author",
    "bookmark",
    "canonical",
    "chapter",
    "contents",
    "copyright",
    "external",
    "first",
    "glossary",
    "help",
    "home",
    "index",
    "last",
    "license",
    "me",
    "nofollow",
    "noopener",
    "noreferrer",
    "prev",
    "privacy-policy",
    "profile",
    "publisher",
    "section",
    "start",
    "subsection",
    "tag",
    "terms-of-service",
    "toc",
    "up",
];

/// What an address is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Use {
    /// A reader follows it by hand: it may lead out of the book.
    Link,
    /// Shown or played with the page.
    Load,
    /// As `Load`, but a part of the page, not a picture of its own.
    Part,
    /// As `Load`, but it has to be a sound of the book. Players go by what is in a file, whatever type it says it has, and
    /// may load what it names: a list of sounds, or an MP4 that leads elsewhere.
    Sound,
    /// As `Load`, but it may load more itself.
    Sheet,
}

/// A link to a place inside a file.
struct Target<'a> {
    from: &'a str,
    line: Option<usize>,
    to: &'a str,
    fragment: String,
}

/// Where `<use>` stands. Within what another one shows, it would make more and more of it, until no browser is done.
#[derive(Default)]
struct Shown<'a> {
    /// What each one shows.
    uses: Vec<Target<'a>>,
    /// The places, by file, that have one in them. Every file that has any is there.
    places: BTreeMap<&'a str, BTreeSet<String>>,
    /// The memory all this takes, about.
    size: usize,
}

struct Checker<'a> {
    files: &'a Files,
    package: &'a Package,
    report: &'a mut Report,
    targets: Vec<Target<'a>>,
    ids: BTreeMap<&'a str, BTreeSet<String>>,
    /// The memory the two take, about.
    places: usize,
    shown: Shown<'a>,
}

/// An element that is open.
struct Open {
    /// The namespace an HTML parser gives to what is in it.
    inside: &'static str,
    /// Whether HTML may read its content as mere text.
    text: bool,
    ids: Vec<String>,
    /// Whether a `<use>` in it has been noted.
    uses: bool,
}

/// A `<style>` that is being read.
struct Style {
    text: String,
    /// Where its content begins: the byte, the line, and how many elements are open around it.
    from: usize,
    line: Option<usize>,
    depth: usize,
}

/// The document that is being read.
struct Document<'a> {
    file: &'a str,
    source: &'a str,
    chapter: bool,
    open: Vec<Open>,
    style: Option<Style>,
    /// How many elements are open around the table of contents that is being read.
    contents: Option<usize>,
    /// Whether there was one, and whether something was in it.
    has_contents: bool,
    has_entries: bool,
    /// Whether it has a list, as EPUB wants it.
    has_list: bool,
    /// The ids so far.
    ids: BTreeSet<String>,
}

pub(crate) fn check(files: &Files, package: &Package, report: &mut Report) {
    let mut checker = Checker {
        files,
        package,
        report,
        targets: Vec::new(),
        ids: BTreeMap::new(),
        places: 0,
        shown: Shown::default(),
    };
    for (file, kind) in &package.files {
        match kind {
            Kind::Chapter | Kind::Svg | Kind::Overlay => checker.document(file, *kind),
            Kind::Css => match std::str::from_utf8(&files[file]) {
                Ok(text) => {
                    // One mark at the beginning is no part of the text; a second one is, and begins a name.
                    checker.sheet(file, text.strip_prefix('\u{feff}').unwrap_or(text), &Some);
                }
                Err(_) => checker.report.refuse(Rule::Xml, file, None, "not UTF-8"),
            },
            Kind::Media | Kind::Ncx => {}
        }
    }
    checker.nested();
    if checker.places > MAX_PLACES {
        checker.report.hint(Rule::Order, "", None, "too many links and places to see whether every one is there");
        return;
    }
    // Only now every id is known. A reader gets to the right file even so, so this is a hint.
    for Target { from, line, to, fragment } in &checker.targets {
        if checker.ids.get(to).is_some_and(|ids| !ids.contains(fragment)) {
            checker.report.hint(Rule::Order, from, *line, format!("there is no place {fragment:?} in {to}"));
        }
    }
}

/// The attribute without a prefix, in upper or lower case, as HTML reads it.
fn attribute<'a>(tag: &'a Tag, name: &str) -> Option<&'a str> {
    let mut all = tag.attributes.iter();
    all.find(|one| one.prefix.is_empty() && one.local.eq_ignore_ascii_case(name)).map(|one| one.value.as_str())
}

/// What the `rel` of a `<link>` says. In an SVG there may be a `REL` beside it, and which one counts is not asked: all do.
fn relations(tag: &Tag) -> String {
    let all = tag.attributes.iter().filter(|one| one.prefix.is_empty() && one.local.eq_ignore_ascii_case("rel"));
    all.map(|one| one.value.as_str()).collect::<Vec<_>>().join(" ")
}

/// Whether an element belongs to another vocabulary, as those in the `<metadata>` of an SVG do: its name means nothing here.
/// In a chapter it needs a prefix for that, as HTML knows no namespaces.
fn is_foreign(tag: &Tag, chapter: bool) -> bool {
    !["", XHTML, SVG, MATHML, SMIL].contains(&tag.namespace.as_str()) && !(chapter && tag.prefix.is_empty())
}

/// The namespace an HTML parser gives an element of this name that stands in `inside`.
fn html_namespace(inside: &'static str, name: &str) -> &'static str {
    match name {
        "svg" if inside != SVG => SVG,
        "math" if inside == XHTML => MATHML,
        _ => inside,
    }
}

/// The namespace an HTML parser gives what is in an element.
fn html_inside(namespace: &'static str, name: &str, tag: &Tag) -> &'static str {
    let html = match namespace {
        SVG => matches!(name, "foreignobject" | "desc" | "title"),
        MATHML if name == "annotation-xml" => attribute(tag, "encoding")
            .is_some_and(|one| ["text/html", "application/xhtml+xml"].contains(&one.to_ascii_lowercase().as_str())),
        MATHML => matches!(name, "mi" | "mo" | "mn" | "ms" | "mtext"),
        _ => false,
    };
    if html && tag.prefix.is_empty() { XHTML } else { namespace }
}

impl<'a> Checker<'a> {
    fn document(&mut self, file: &'a str, kind: Kind) {
        let Ok(source) = std::str::from_utf8(&self.files[file]) else {
            return self.report.refuse(Rule::Xml, file, None, "not UTF-8");
        };
        let mut document = Document {
            file,
            source,
            chapter: kind == Kind::Chapter,
            open: Vec::new(),
            style: None,
            contents: None,
            has_contents: false,
            has_entries: false,
            has_list: false,
            ids: BTreeSet::new(),
        };
        self.ids.insert(file, BTreeSet::new());
        // Taken out for the time of reading, as the closure needs the rest of `self`.
        let mut report = std::mem::take(self.report);
        xml::read(file, source.as_bytes(), document.chapter, &mut report, |report, event, line| {
            std::mem::swap(self.report, report);
            self.event(&mut document, event, line);
            std::mem::swap(self.report, report);
        });
        *self.report = report;
        if self.package.nav.as_deref() != Some(file) {
            return;
        }
        if document.has_entries && !document.has_list {
            self.report.hint(Rule::Package, file, None, "the table of contents is no list (`<ol>`)");
        }
        if !document.has_entries {
            let what = if document.has_contents {
                "the table of contents has no entry"
            } else {
                "it has no `<nav epub:type=\"toc\">`, the table of contents"
            };
            self.report.refuse(Rule::Package, file, None, what);
        }
    }

    fn event(&mut self, document: &mut Document<'a>, event: &Event, line: &dyn Fn(usize) -> Option<usize>) {
        let (file, chapter) = (document.file, document.chapter);
        let in_text = document.open.last().is_some_and(|open| open.text);
        match event {
            Event::Start(tag) | Event::Empty(tag) => {
                let empty = matches!(event, Event::Empty(_));
                let at = line(tag.span.start);
                let foreign = is_foreign(tag, chapter);
                // Read as HTML, upper and lower case would be the same.
                let name = tag.local.to_ascii_lowercase();
                let inside = document.open.last().map_or(XHTML, |open| open.inside);
                let namespace = if tag.prefix.is_empty() { html_namespace(inside, &name) } else { inside };
                if document.style.is_some() {
                    self.report.refuse(Rule::Xml, file, at, "an element inside `<style>`");
                }
                if chapter && (foreign || !ACTIVE.contains(&name.as_str())) {
                    self.as_html(file, tag, namespace, at);
                    if empty && TEXT.contains(&name.as_str()) {
                        let what = format!("`<{name}/>` is not closed in HTML: write `<{name}></{name}>`");
                        self.report.refuse(Rule::Xml, file, at, what);
                    }
                }
                self.element(document, tag, &name, foreign, at);
                let ids = tag.attributes.iter().filter(|one| one.local.eq_ignore_ascii_case("id"));
                let ids: Vec<String> = ids.map(|one| one.value.clone()).collect();
                for id in &ids {
                    // `places` has counted it already.
                    if self.places <= MAX_PLACES && !document.ids.insert(id.clone()) {
                        self.report.hint(Rule::Order, file, at, format!("the id {id:?} is there more than once"));
                    }
                }
                let uses = name == "use" && !foreign;
                if uses {
                    self.has_use(document, &ids);
                }
                if tag.namespace == XHTML {
                    if name == "nav" && document.contents.is_none() && names_contents(tag) {
                        document.has_contents = true;
                        document.contents = (!empty).then_some(document.open.len());
                    }
                    document.has_list |= name == "ol" && document.contents.is_some();
                    document.has_entries |=
                        name == "a" && document.contents.is_some() && attribute(tag, "href").is_some();
                }
                if empty {
                    return;
                }
                if name == "style" && !foreign && document.style.is_none() {
                    let from = tag.span.end;
                    let depth = document.open.len();
                    document.style = Some(Style { text: String::new(), from, line: line(from), depth });
                }
                document.open.push(Open {
                    inside: html_inside(namespace, &name, tag),
                    text: in_text || TEXT.contains(&name.as_str()),
                    ids,
                    uses,
                });
            }
            Event::Text(text) => {
                if chapter && text.cdata {
                    self.cdata(document, text, in_text, line(text.span.start));
                }
                if let Some(style) = &mut document.style {
                    style.text.push_str(&text.text);
                }
            }
            Event::Comment(comment) if chapter => {
                let what = if comment.text.starts_with('>') || comment.text.starts_with("->") {
                    "a comment that begins with `>`, where it would end in HTML"
                } else if in_text {
                    "a comment inside `<style>`, `<title>` or `<noscript>`, where HTML has none"
                } else {
                    return;
                };
                self.report.refuse(Rule::Xml, file, line(comment.span.start), what);
            }
            Event::End(end) => {
                document.open.pop();
                let depth = document.open.len();
                document.contents = document.contents.filter(|contents| *contents != depth);
                if let Some(style) = document.style.take_if(|style| style.depth == depth) {
                    self.style(document, &style, end.span.start);
                }
            }
            _ => {}
        }
    }

    /// What of an element HTML would read differently from XML.
    fn as_html(&mut self, file: &str, tag: &Tag, namespace: &str, line: Option<usize>) {
        let upper = |name: &str| name.contains(|c: char| c.is_ascii_uppercase());
        if tag.namespace == XHTML {
            let mut names = tag.attributes.iter().filter(|one| one.prefix.is_empty()).map(|one| one.local);
            let name = names.find(|name| upper(name) && !name.to_ascii_lowercase().starts_with("data-"));
            if let Some(name) = Some(tag.local).filter(|name| upper(name)).or(name) {
                self.report.refuse(Rule::Xml, file, line, format!("`{name}` has to be in lower case"));
            }
        }
        if tag.prefix.is_empty() && tag.namespace != namespace && !is_foreign(tag, false) {
            let what = format!(
                "`<{}>` is in the namespace {:?}, but HTML reads it in {namespace:?}",
                tag.local, tag.namespace
            );
            self.report.refuse(Rule::Xml, file, line, what);
        }
    }

    /// Outside of SVG and MathML, HTML ends a CDATA section at the first `>`, and in mere text there is none.
    fn cdata(&mut self, document: &Document, text: &Text, in_text: bool, line: Option<usize>) {
        let sign = match (&document.style, in_text) {
            (Some(_), _) => "</",
            (None, true) => "<",
            (None, false) => ">",
        };
        if text.text.contains(sign) {
            let what = format!("a CDATA section with `{sign}` in it, which HTML reads differently");
            self.report.refuse(Rule::Xml, document.file, line, what);
        }
    }

    /// The content of a `<style>`, as XML reads it and, in a chapter, also as HTML does: everything as it is written.
    fn style(&mut self, document: &Document<'a>, style: &Style, to: usize) {
        let line = |line: usize| style.line.map(|from| from + line - 1);
        let written = document.source.get(style.from..to).unwrap_or_default();
        // It was blanked out before, but a browser takes it out: what is around it may be one word there.
        if written.contains("<?") {
            self.report.refuse(Rule::Xml, document.file, style.line, "a processing instruction inside `<style>`");
        }
        let before = self.report.count();
        self.sheet(document.file, &style.text, &line);
        if document.chapter && written != style.text && self.report.count() == before {
            self.sheet(document.file, written, &line);
        }
    }

    fn element(&mut self, document: &Document<'a>, tag: &Tag, name: &str, foreign: bool, line: Option<usize>) {
        let file = document.file;
        if !foreign && ACTIVE.contains(&name) {
            self.report.refuse(Rule::Passive, file, line, format!("`<{name}>` is not allowed"));
            return;
        }
        for attribute in &tag.attributes {
            let (local, value) = (attribute.local.to_ascii_lowercase(), attribute.value.as_str());
            let bare = attribute.prefix.is_empty();
            match local.as_str() {
                local if bare && local.len() > 2 && local.starts_with("on") => {
                    self.report.refuse(Rule::Passive, file, line, format!("`{local}` runs a script"));
                }
                "base" if attribute.prefix == "xml" => {
                    self.report.refuse(Rule::Passive, file, line, "`xml:base` changes where links lead");
                }
                "http-equiv" if name == "meta" => self.http_equiv(file, tag, value.trim(), line),
                "charset" if matches!(name, "meta" | "link") => self.encoding(file, value, line),
                "attributename" if value.trim().to_ascii_lowercase().ends_with("href") => {
                    self.report.refuse(Rule::Passive, file, line, "an animation that changes a link");
                }
                "ping" if bare => {
                    self.report.refuse(Rule::Local, file, line, "`ping` tells a server who follows a link");
                }
                "attributionsrc" if bare => {
                    self.report.refuse(Rule::Local, file, line, "`attributionsrc` tells a server who sees the page");
                }
                "style" if bare => self.style_attribute(document, tag, attribute.name, value, line),
                "id" => self.place(file, value),
                "name" if name == "a" => self.place(file, value),
                // Empty, it says that nobody knows.
                "lang" if !foreign && !value.is_empty() && !is_language(value) => {
                    self.report.hint(Rule::Package, file, line, format!("{value:?} is no language, like `en`"));
                }
                // Whatever it says, no program knows it.
                _ if foreign => {}
                "href" => {
                    let usage = match name {
                        "a" | "area" => Use::Link,
                        "link" => link(&relations(tag)),
                        "use" => Use::Part,
                        _ if tag.namespace == MATHML => Use::Link,
                        _ => Use::Load,
                    };
                    self.address(file, line, value, usage);
                }
                // In old MathML it is a colour.
                "background" if tag.namespace == MATHML && !matches!(name, "body" | "table" | "td" | "th" | "tr") => {}
                "src" if matches!(name, "audio" | "source") => self.address(file, line, value, Use::Sound),
                "src" | "poster" | "background" | "altimg" | "textref" | "manifest" | "lowsrc" | "dynsrc" => {
                    self.address(file, line, value, Use::Load);
                }
                "srcset" | "imagesrcset" => {
                    srcset(value).for_each(|url| self.address(file, line, url, Use::Load));
                }
                // Many attributes of SVG are style.
                _ if tag.namespace != XHTML && value.contains('(') => {
                    self.style_attribute(document, tag, attribute.name, value, line);
                }
                _ => {}
            }
        }
        if name == "img" && self::attribute(tag, "alt").is_none() {
            self.report.hint(Rule::Files, file, line, "a picture without a description (`alt`)");
        }
    }

    fn http_equiv(&mut self, file: &str, tag: &Tag, name: &str, line: Option<usize>) {
        if name.eq_ignore_ascii_case("refresh") {
            self.report.refuse(Rule::Passive, file, line, "`<meta http-equiv=\"refresh\">` leads away by itself");
        } else if name.eq_ignore_ascii_case("link") {
            self.report.refuse(Rule::Local, file, line, "`<meta http-equiv=\"link\">` can load something");
        } else if name.eq_ignore_ascii_case("content-type") {
            let content = attribute(tag, "content").unwrap_or_default().to_ascii_lowercase();
            // Browsers pass over a `charset` without a `=` and go on to the next, so every one is looked at.
            for charset in content.split("charset").skip(1).filter_map(|one| one.trim_start().strip_prefix('=')) {
                let charset = charset.split(';').next().unwrap_or_default();
                self.encoding(file, charset.trim().trim_matches(['"', '\'']), line);
            }
        }
    }

    /// Another encoding would make another text of the same bytes.
    fn encoding(&mut self, file: &str, name: &str, line: Option<usize>) {
        if !matches!(name.trim().to_ascii_lowercase().as_str(), "utf-8" | "utf8") {
            self.report.refuse(Rule::Xml, file, line, format!("it says its encoding is {name:?}, not UTF-8"));
        }
    }

    /// Notes a `<use>` with these ids for everything it stands in.
    fn has_use(&mut self, document: &mut Document<'a>, ids: &[String]) {
        let places = self.shown.places.entry(document.file).or_default();
        let open = document.open.iter_mut().rev();
        let around = open.map_while(|open| (!std::mem::replace(&mut open.uses, true)).then_some(&open.ids));
        for id in ids.iter().chain(around.flatten()) {
            self.shown.size += id.len() + 64;
            if self.shown.size <= MAX_PLACES {
                places.insert(id.clone());
            }
        }
    }

    /// Refuses every `<use>` that shows something with another one in it. Only when all files are read is that known.
    fn nested(&mut self) {
        let Shown { uses, places, size } = std::mem::take(&mut self.shown);
        if size > MAX_PLACES {
            return self.report.refuse(Rule::Passive, "", None, "too many `<use>` to see what they show");
        }
        for Target { from, line, to, fragment } in uses {
            let nested = places.get(to).is_some_and(|ids| {
                // The whole file, or a place named in another way than by its id.
                fragment.is_empty() || fragment.contains('(') || ids.contains(&fragment)
            });
            if nested {
                let what = "a `<use>` that shows something with another `<use>` in it";
                self.report.refuse(Rule::Passive, from, line, what);
            }
        }
    }

    /// A place links can lead to.
    fn place(&mut self, file: &str, id: &str) {
        self.places += id.len() + 64;
        if self.places <= MAX_PLACES
            && let Some(ids) = self.ids.get_mut(file)
        {
            ids.insert(id.to_owned());
        }
    }

    /// An attribute with CSS. Where XML reads a space, HTML may read the end of a line, and that ends a string
    /// and is no escape.
    fn style_attribute(&mut self, document: &Document<'a>, tag: &Tag, name: &str, value: &str, line: Option<usize>) {
        let before = self.report.count();
        self.sheet(document.file, value, &|_| line);
        let source = document.source.get(tag.span.clone()).unwrap_or_default();
        if document.chapter
            && value.contains(['"', '\'', '\\'])
            && source.contains(['\n', '\r'])
            && self.report.count() == before
            && let Some((_, written)) = xml::attributes(source).find(|one| one.0 == name)
        {
            self.sheet(document.file, &with_lines(value, written), &|_| line);
        }
    }

    fn sheet(&mut self, file: &'a str, text: &str, line: &dyn Fn(usize) -> Option<usize>) {
        if text.len() > MAX_SHEET {
            let what = format!("a style sheet larger than {} MiB", MAX_SHEET >> 20);
            return self.report.refuse(Rule::Files, file, None, what);
        }
        let before = self.report.count();
        let mut read = |text: &str, all, line: &dyn Fn(usize) -> Option<usize>| {
            css::read(text, all, |at, found| match found {
                Found::Address(url, true) => self.address(file, line(at), &url, Use::Sheet),
                Found::Address(url, false) => self.address(file, line(at), &url, Use::Load),
                Found::Unclear(what) => self.report.refuse(Rule::Local, file, line(at), what),
                Found::Encoding(name) => self.encoding(file, &name, line(at)),
            });
            self.report.count() != before
        };
        if read(text, false, line) || css::ambiguous(text) && read(text, true, line) {
            return;
        }
        for (from, rule) in css::hasty(text).filter(|(_, rule)| rule.to_ascii_lowercase().starts_with("@import")) {
            if read(rule, false, &|at| line(from + at - 1)) {
                return;
            }
            // The address as it is written, with or without quotes.
            let url = rule["@import".len()..].trim_start();
            let url = if url.to_ascii_lowercase().starts_with("url(") { url[4..].trim_start() } else { url };
            let url = url.strip_prefix(['"', '\'']).unwrap_or(url);
            if leaves(url) {
                return self.address(file, line(from), url, Use::Sheet);
            }
        }
    }

    fn address(&mut self, file: &'a str, line: Option<usize>, written: &str, usage: Use) {
        let url = &cleaned(written);
        let shown = || url.chars().take(80).collect::<String>();
        if let Some(scheme) = scheme(url) {
            let runs = matches!(scheme.as_str(), "javascript" | "vbscript");
            let inside = matches!(scheme.as_str(), "data" | "file" | "blob" | "filesystem");
            if runs || usage == Use::Link && inside {
                self.report.refuse(Rule::Passive, file, line, format!("a link with `{scheme}:` is not allowed"));
            } else if scheme == "data" {
                if usage != Use::Load {
                    let what = format!("{:?} is written into the address; it has to be a file of the book", shown());
                    self.report.refuse(Rule::Local, file, line, what);
                } else if !harmless_data(url) {
                    let what = format!("{:?} is written into the address, but says neither picture nor font", shown());
                    self.report.refuse(Rule::Local, file, line, what);
                }
            } else if usage != Use::Link {
                self.outside(file, line, &shown());
            }
            return;
        }
        if url.starts_with(['/', '\\']) && url[1..].starts_with(['/', '\\']) {
            if usage != Use::Link {
                self.outside(file, line, &shown());
            }
            return;
        }
        let to = resolve(file, url).filter(|to| self.files.contains_key(to));
        let Some(to) = to else {
            self.report.refuse(Rule::Order, file, line, format!("{:?} leads to no file of the book", shown()));
            return;
        };
        let package = self.package;
        let listed = package.files.get_key_value(&to).filter(|(_, kind)| **kind != Kind::Ncx);
        let Some((to, kind)) = listed else {
            let what =
                format!("{:?} leads to a file that belongs to the packing of the book, not to its content", shown());
            self.report.refuse(Rule::Files, file, line, what);
            return;
        };
        let wrong = match usage {
            Use::Sheet if *kind != Kind::Css => "is loaded as a style sheet, but is none",
            Use::Sound if !package.media.get(to).is_some_and(|media| media.starts_with("audio/")) => {
                "is played as a sound, but is none"
            }
            Use::Link if matches!(kind, Kind::Css | Kind::Overlay) => "is linked, but is nothing to look at",
            _ => "",
        };
        if !wrong.is_empty() {
            self.report.refuse(Rule::Files, file, line, format!("{:?} {wrong}", shown()));
        }
        if usage == Use::Part {
            let fragment = url.split_once('#').map_or("", |(_, fragment)| fragment);
            self.shown.size += fragment.len() + 64;
            if self.shown.size <= MAX_PLACES {
                let fragment = String::from_utf8_lossy(&percent::decode(fragment)).into_owned();
                self.shown.uses.push(Target { from: file, line, to, fragment });
            }
        }
        if let Some((_, fragment)) = url.split_once('#')
            && usage == Use::Link
            && !fragment.is_empty()
            // Other ways to name a place than an id.
            && !fragment.contains(['(', '='])
        {
            self.places += fragment.len() + 64;
            if self.places <= MAX_PLACES {
                let fragment = String::from_utf8_lossy(&percent::decode(fragment)).into_owned();
                self.targets.push(Target { from: file, line, to, fragment });
            }
        }
    }

    fn outside(&mut self, file: &str, line: Option<usize>, url: &str) {
        self.report.refuse(Rule::Local, file, line, format!("{url:?} would be loaded from outside the book"));
    }
}

/// Whether a `<nav>` is the table of contents.
pub(crate) fn names_contents(tag: &Tag) -> bool {
    tag.attributes.iter().any(|one| {
        one.namespace == OPS && one.local == "type" && one.value.split_whitespace().any(|word| word == "toc")
    })
}

/// The value of an attribute with the ends of lines that are `written` in it, which XML reads as spaces.
fn with_lines<'a>(value: &'a str, written: &str) -> Cow<'a, str> {
    if !written.contains(['\n', '\r']) {
        return value.into();
    }
    let mut written = written.chars().peekable();
    let mut character = |c| match written.next() {
        Some('&') => {
            // A reference stands for one character.
            written.find(|c| *c == ';');
            c
        }
        Some('\r') => {
            written.next_if_eq(&'\n');
            '\n'
        }
        Some('\n') => '\n',
        _ => c,
    };
    value.chars().map(&mut character).collect::<String>().into()
}

/// What a `<link>` with this `rel` does. Words nobody knows are taken as if they loaded something.
fn link(rel: &str) -> Use {
    let rel = rel.to_ascii_lowercase();
    let mut words = rel.split_ascii_whitespace();
    if words.clone().any(|word| word == "stylesheet") {
        return Use::Sheet;
    }
    // `cc:license` or `schema.dc` name something in another vocabulary.
    let says = |word: &str| SAYING.contains(&word) || word.contains(':') || word.starts_with("schema.");
    if words.all(says) { Use::Link } else { Use::Load }
}

/// Data written into the address itself, of a kind that can load and run nothing.
fn harmless_data(url: &str) -> bool {
    let data: String = url.chars().skip(5).skip_while(|c| *c == ' ').take(40).collect();
    let data = data.to_ascii_lowercase();
    ["image/", "font/", "application/font", "application/x-font", "application/vnd.ms-opentype"]
        .iter()
        .any(|kind| data.starts_with(kind))
}

/// An address as browsers read it: no line breaks and tabs, and no control characters around it.
fn cleaned(written: &str) -> String {
    let url: String = written.chars().filter(|c| !matches!(c, '\t' | '\n' | '\r')).collect();
    url.trim_matches(|c: char| c <= ' ').to_owned()
}

/// Whether an address names a scheme or a host; `\` is `/`.
fn leaves(written: &str) -> bool {
    let url = cleaned(written);
    scheme(&url).is_some() || url.starts_with(['/', '\\']) && url[1..].starts_with(['/', '\\'])
}

pub(crate) fn scheme(url: &str) -> Option<String> {
    let (scheme, _) = url.split_once(':')?;
    let word = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b));
    word.then(|| scheme.to_ascii_lowercase())
}

/// The addresses in a `srcset`: each up to a space, with a comma after its size. One by one, as a list of them could take
/// many times the memory of the text.
fn srcset(value: &str) -> impl Iterator<Item = &str> {
    let mut rest = value;
    std::iter::from_fn(move || {
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ',');
        if rest.is_empty() {
            return None;
        }
        let end = rest.find(|c: char| c.is_ascii_whitespace()).unwrap_or(rest.len());
        let url = &rest[..end];
        rest = &rest[end..];
        if !url.ends_with(',') {
            rest = rest.find(',').map_or("", |comma| &rest[comma..]);
        }
        Some(url.trim_end_matches(','))
    })
}

/// The file an address in `from` leads to, if it stays in the book.
pub(crate) fn resolve(from: &str, url: &str) -> Option<String> {
    let url = url.split(['#', '?']).next().unwrap_or_default();
    if url.is_empty() {
        return Some(from.to_owned());
    }
    if url.starts_with('/') || url.contains('\\') || scheme(url).is_some() {
        return None;
    }
    // Of the folder, without a `/` at its end. Every link comes through here, so nothing is split.
    let mut path = from[..from.rfind('/').unwrap_or(0)].to_owned();
    for part in url.split('/') {
        let part = String::from_utf8(percent::decode(part)).ok()?;
        match part.as_str() {
            "." => {}
            ".." if path.is_empty() => return None,
            ".." => path.truncate(path.rfind('/').unwrap_or(0)),
            part if part.is_empty() || part.contains('/') => return None,
            part => {
                if !path.is_empty() {
                    path.push('/');
                }
                path.push_str(part);
            }
        }
    }
    Some(path)
}

#[cfg(test)]
mod tests {
    use super::{Use, link, resolve, srcset, with_lines};

    #[test]
    fn addresses() {
        let to = |url| resolve("a/b/c.xhtml", url);
        assert_eq!(to("d%20e.png?x#y").as_deref(), Some("a/b/d e.png"));
        assert_eq!(to("../d.png").as_deref(), Some("a/d.png"));
        assert_eq!(to("%2e%2E/./d.png").as_deref(), Some("a/d.png"));
        assert_eq!(to("#x").as_deref(), Some("a/b/c.xhtml"));
        for out in ["../../../d", "/a/b/c.xhtml", "x%2Fy", "https:x", "\\x", ".//d", "d/"] {
            assert_eq!(to(out), None, "{out}");
        }
        let srcset = |value| srcset(value).collect::<Vec<_>>();
        assert_eq!(srcset("a.png 1x, b,c.png 2x,d.png"), ["a.png", "b,c.png", "d.png"]);
        assert_eq!(srcset("data:image/png;base64,AA== 1x, , b.png,"), ["data:image/png;base64,AA==", "b.png"]);
        for (rel, usage) in [
            ("alternate StyleSheet", Use::Sheet),
            ("icon", Use::Load),
            ("shortcut icon", Use::Load),
            ("dns-prefetch", Use::Load),
            ("compression-dictionary", Use::Load),
            ("license", Use::Link),
            ("prev", Use::Link),
            ("cc:license", Use::Link),
            ("dcterms:isPartOf", Use::Link),
            ("schema.DC", Use::Link),
            ("", Use::Link),
        ] {
            assert_eq!(link(rel), usage, "{rel}");
        }
    }

    #[test]
    fn ends_of_lines_in_attributes() {
        assert_eq!(with_lines("a 'b  c", "a &apos;b\r\n\nc"), "a 'b\n\nc");
        assert_eq!(with_lines("a\n b", "a&#10;\nb"), "a\n\nb");
    }
}
