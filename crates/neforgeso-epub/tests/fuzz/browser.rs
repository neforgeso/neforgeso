// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a browser would do with a file as soon as it is open, read with other parsers than the profile's own: html5ever and
//! cssparser, which Servo and Firefox use, and roxmltree. It is written from the standards, not from `src/`, and says rather
//! too much than too little.

use cssparser::{ParseError, Parser, Token};
use html5ever::tendril::TendrilSink;
use markup5ever_rcdom::{Handle, NodeData, RcDom};

const XHTML: &str = "http://www.w3.org/1999/xhtml";
const SVG: &str = "http://www.w3.org/2000/svg";
const MATHML: &str = "http://www.w3.org/1998/Math/MathML";
const XLINK: &str = "http://www.w3.org/1999/xlink";
const XML: &str = "http://www.w3.org/XML/1998/namespace";

/// The elements of SVG that load what they refer to, or did once.
const REFERRING: &[&str] = &[
    "image",
    "feImage",
    "use",
    "script",
    "font-face-uri",
    "cursor",
    "tref",
    "mpath",
    "textPath",
    "pattern",
    "filter",
    "linearGradient",
    "radialGradient",
    "animate",
    "set",
    "animateMotion",
    "animateTransform",
    "audio",
    "video",
];
/// The attributes of SVG that are read as CSS and may hold an address, and those of its animations.
const STYLING: &[&str] = &[
    "fill",
    "stroke",
    "mask",
    "filter",
    "clip-path",
    "cursor",
    "marker",
    "marker-start",
    "marker-mid",
    "marker-end",
    "color-profile",
    "to",
    "from",
    "by",
    "values",
];

/// What is written into a page or a style sheet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Chapter,
    Svg,
    Css,
}

/// An element as either parser gives it.
struct Element {
    namespace: String,
    name: String,
    /// Namespace, name and value.
    attributes: Vec<(String, String, String)>,
    /// The text right in it.
    text: String,
}

impl Element {
    fn get(&self, name: &str) -> Option<&str> {
        self.attributes.iter().find(|one| one.0.is_empty() && one.1 == name).map(|one| one.2.as_str())
    }
}

/// Everything in the file that connects to somewhere or runs, without a hand on it.
pub fn acts(kind: Kind, text: &str) -> Vec<String> {
    let mut found = Vec::new();
    if kind == Kind::Css {
        // One mark at the beginning belongs to the encoding.
        css(text.strip_prefix('\u{feff}').unwrap_or(text), true, &mut found);
        return found;
    }
    match read_xml(text, &mut found) {
        Ok(elements) => elements.iter().for_each(|one| element(one, &mut found)),
        // It does not know the prefix every XML has; such an element does nothing.
        Err(roxmltree::Error::UnknownNamespace(prefix, _)) if prefix == "xml" => {}
        Err(error) => found.push(format!("another parser says it is no XML: {error}")),
    }
    if kind == Kind::Chapter {
        let before = found.len();
        read_html(text).iter().for_each(|one| element(one, &mut found));
        found[before..].iter_mut().for_each(|one| one.push_str(" [as HTML]"));
    }
    found
}

/// The links that lead out by themselves when somebody follows them.
pub fn links_out(kind: Kind, text: &str) -> Vec<String> {
    let mut elements = read_xml(text, &mut Vec::new()).unwrap_or_default();
    if kind == Kind::Chapter {
        elements.extend(read_html(text));
    }
    let attributes = elements.into_iter().flat_map(|one| one.attributes);
    attributes.filter(|(_, name, value)| name == "href" && outside(value)).map(|(.., value)| value).collect()
}

fn read_xml(text: &str, found: &mut Vec<String>) -> Result<Vec<Element>, roxmltree::Error> {
    let options = roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() };
    let document = roxmltree::Document::parse_with_options(text, options)?;
    let declaration = text.trim_start_matches('\u{feff}').split("?>").next().filter(|one| one.starts_with("<?xml "));
    if let Some((_, encoding)) = declaration.and_then(|one| one.split_once("encoding"))
        && !encoding.to_ascii_lowercase().contains("utf-8")
    {
        found.push(format!("another encoding: {encoding}"));
    }
    let mut elements = Vec::new();
    for node in document.descendants() {
        if node.pi().is_some_and(|one| one.target.eq_ignore_ascii_case("xml-stylesheet")) {
            found.push("a style sheet by an instruction".into());
        }
        if node.is_element() {
            elements.push(Element {
                namespace: node.tag_name().namespace().unwrap_or_default().into(),
                name: node.tag_name().name().into(),
                attributes: node
                    .attributes()
                    .map(|one| (one.namespace().unwrap_or_default().into(), one.name().into(), one.value().into()))
                    .collect(),
                text: node.children().filter(|one| one.is_text()).filter_map(|one| one.text()).collect(),
            });
        }
    }
    Ok(elements)
}

fn read_html(text: &str) -> Vec<Element> {
    // Without scripts, as every reader has it.
    let mut options = html5ever::ParseOpts::default();
    options.tree_builder.scripting_enabled = false;
    let document = html5ever::parse_document(RcDom::default(), options).one(text);
    let (mut elements, mut open) = (Vec::new(), vec![document.document.clone()]);
    while let Some(node) = open.pop() {
        open.extend(node.children.borrow().iter().cloned());
        if let NodeData::Element { name, attrs, template_contents, .. } = &node.data {
            open.extend(template_contents.borrow().iter().cloned());
            elements.push(Element {
                namespace: name.ns.to_string(),
                name: name.local.to_string(),
                attributes: attrs
                    .borrow()
                    .iter()
                    .map(|one| (one.name.ns.to_string(), one.name.local.to_string(), one.value.to_string()))
                    .collect(),
                text: node.children.borrow().iter().filter_map(text_of).collect(),
            });
        }
    }
    elements
}

fn text_of(node: &Handle) -> Option<String> {
    if let NodeData::Text { contents } = &node.data { Some(contents.borrow().to_string()) } else { None }
}

/// Whether an address in a page of the book leads out of it (<https://url.spec.whatwg.org/>).
fn outside(address: &str) -> bool {
    let address = address.trim_matches(|c: char| c <= ' ').replace(['\t', '\n', '\r'], "").replace('\\', "/");
    let scheme = address.split_once(':').map(|one| one.0).filter(|scheme| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    });
    match scheme {
        Some(scheme) => !scheme.eq_ignore_ascii_case("data") && !address.starts_with("https://reader.invalid/"),
        None => address.starts_with("//"),
    }
}

/// Whether a player would get something else than a sound of the book: it goes by what is in it, and that may be a list.
fn is_no_sound(address: &str) -> bool {
    let address = address.trim_matches(|c: char| c <= ' ').to_ascii_lowercase().replace(['\t', '\n', '\r'], "");
    address.starts_with("data:") || !address.split(['#', '?']).next().unwrap_or_default().ends_with(".m4a")
}

fn element(one: &Element, found: &mut Vec<String>) {
    let Element { namespace, name, .. } = one;
    let (html, svg) = (namespace == XHTML, namespace == SVG);
    if !html && !svg && namespace != MATHML {
        return;
    }
    let mut say = |what: &str, value: &str| found.push(format!("<{name}> {what}: {value}"));
    let active = [
        "script",
        "iframe",
        "frame",
        "object",
        "embed",
        "applet",
        "base",
        "portal",
        "fencedframe",
        "form",
        "video",
        "handler",
        "listener",
    ];
    if html && active.contains(&name.as_str()) || svg && ["script", "handler", "listener"].contains(&name.as_str()) {
        say("is active", "");
    }
    let rel = one.get("rel").unwrap_or_default().to_ascii_lowercase();
    let loads = [
        "stylesheet",
        "icon",
        "preload",
        "modulepreload",
        "prefetch",
        "prerender",
        "preconnect",
        "dns-prefetch",
        "next",
        "search",
        "manifest",
        "apple-touch-icon",
        "apple-touch-icon-precomposed",
        "apple-touch-startup-image",
        "mask-icon",
        "fluid-icon",
        "compression-dictionary",
        "pingback",
        "import",
        "subresource",
        "serviceworker",
    ];
    let link_loads = rel.split_ascii_whitespace().any(|word| loads.contains(&word));
    for (space, key, value) in &one.attributes {
        let bare = space.is_empty();
        if bare && key.starts_with("on") && key.len() > 2 {
            say(key, value);
        }
        if space == XML && key == "base" {
            say("xml:base", value);
        }
        let name = name.as_str();
        let address = match key.as_str() {
            "href" if html => bare && name == "link" && link_loads,
            "href" if svg => (bare || space == XLINK) && REFERRING.contains(&name),
            "src" if html => bare && ["audio", "img", "input", "source", "track"].contains(&name),
            "src" => bare && name == "mglyph",
            "background" => {
                html && bare && ["body", "table", "tbody", "td", "tfoot", "th", "thead", "tr"].contains(&name)
            }
            "lowsrc" | "dynsrc" | "attributionsrc" => html && bare && name == "img",
            "manifest" => html && bare && name == "html",
            _ => false,
        };
        let sheet = html
            && key == "href"
            && rel.contains("stylesheet")
            && value.trim().to_ascii_lowercase().starts_with("data:");
        if address
            && (outside(value) || sheet || key == "src" && ["audio", "source"].contains(&name) && is_no_sound(value))
        {
            say(key, value);
        }
        // A link with a script in it needs a hand, but runs then.
        let clean = value.replace(|c: char| c <= ' ', "").to_ascii_lowercase();
        if key == "href" && clean.starts_with("javascript:") && (["a", "area"].contains(&name) || !html && !svg) {
            say(key, value);
        }
        if html
            && bare
            && (key == "srcset" && ["img", "source"].contains(&name) || key == "imagesrcset" && name == "link")
        {
            candidates(value).into_iter().filter(|one| outside(one)).for_each(|one| say(key, one));
        }
        if bare && (key == "style" || svg && STYLING.contains(&key.as_str())) {
            let mut inner = Vec::new();
            css(value, false, &mut inner);
            inner.iter().for_each(|one| say(key, one));
        }
    }
    if svg && one.get("attributeName").is_some_and(|name| name.trim().ends_with("href")) {
        for key in ["to", "from", "by", "values"] {
            let values = one.get(key).unwrap_or_default().split(';');
            values.filter(|one| outside(one)).for_each(|one| say(key, one));
        }
    }
    if html && name == "meta" {
        let content = one.get("content").unwrap_or_default();
        let equiv = one.get("http-equiv").unwrap_or_default().to_ascii_lowercase();
        if ["refresh", "link"].contains(&equiv.as_str()) {
            say(&equiv, content);
        }
        let named = one.get("charset").map(str::to_owned);
        let charset = named.or_else(|| if equiv == "content-type" { charset(content) } else { None });
        // A name nobody knows is passed over.
        let known = ["big5", "gbk", "iso-2022-jp", "shift_jis", "utf-16", "windows-1252"];
        if let Some(charset) = charset.filter(|one| known.contains(&one.trim().to_ascii_lowercase().as_str())) {
            say("another encoding", &charset);
        }
    }
    if (html || svg) && name == "style" {
        css(&one.text, true, found);
    }
}

/// <https://html.spec.whatwg.org/#algorithm-for-extracting-a-character-encoding-from-a-meta-element>
fn charset(content: &str) -> Option<String> {
    let space = |c: char| c.is_ascii_whitespace();
    let lower = content.to_ascii_lowercase();
    let mut rest = lower.as_str();
    loop {
        rest = rest[rest.find("charset")? + 7..].trim_start_matches(space);
        if let Some(value) = rest.strip_prefix('=') {
            let value = value.trim_start_matches(space);
            return match value.chars().next()? {
                quote @ ('"' | '\'') => value[1..].split_once(quote).map(|one| one.0.to_owned()),
                _ => value.split(|c: char| space(c) || c == ';').next().map(str::to_owned),
            };
        }
    }
}

/// <https://html.spec.whatwg.org/#parsing-a-srcset-attribute>; the sizes are not looked at.
fn candidates(value: &str) -> Vec<&str> {
    let (mut found, mut rest) = (Vec::new(), value);
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ',');
        let end = rest.find(|c: char| c.is_ascii_whitespace()).unwrap_or(rest.len());
        let (url, after) = rest.split_at(end);
        if url.is_empty() {
            return found;
        }
        found.push(url.trim_end_matches(','));
        let mut depth = 0;
        let next = after.find(|c| {
            depth += i32::from(c == '(') - i32::from(c == ')' && depth > 0);
            c == ',' && depth == 0
        });
        rest = if url.ends_with(',') { after } else { next.map_or("", |at| &after[at..]) };
    }
}

/// What Chromium's look ahead loads (`css_preload_scanner.cc`), state by state: it goes by characters, not by tokens.
fn look_ahead(text: &str, found: &mut Vec<String>) {
    #[derive(Clone, Copy)]
    enum State {
        Start,
        MaybeComment,
        Comment,
        MaybeEnd,
        RuleStart,
        Rule,
        AfterRule,
        Value,
    }
    let (mut state, mut rule, mut value) = (State::Start, String::new(), String::new());
    for c in text.chars() {
        let space = c.is_ascii_whitespace();
        state = match (state, c) {
            (State::Start, '@') => State::RuleStart,
            (State::Start, '/') => State::MaybeComment,
            (State::Start, _) if space => State::Start,
            (State::Start, _) => return,
            (State::MaybeEnd, '*') => State::MaybeEnd,
            (State::MaybeComment, '*') => State::Comment,
            (State::MaybeComment, _) | (State::MaybeEnd, '/') => State::Start,
            (State::Comment, '*') => State::MaybeEnd,
            (State::Comment | State::MaybeEnd, _) => State::Comment,
            (State::RuleStart, _) if c.is_ascii_alphabetic() => {
                (rule, value) = (c.to_string(), String::new());
                State::Rule
            }
            (State::RuleStart, _) => State::Start,
            (State::Rule | State::AfterRule, ';') => State::Start,
            (State::Rule, _) if space => State::AfterRule,
            (State::Rule, _) => {
                rule.push(c);
                State::Rule
            }
            (State::AfterRule, _) if space => State::AfterRule,
            (State::AfterRule, '{') => return,
            (State::Value, ';') => {
                if !rule.eq_ignore_ascii_case("import") && !rule.eq_ignore_ascii_case("charset") {
                    return;
                }
                let bare = value.trim();
                let bare = if bare.to_ascii_lowercase().starts_with("url(") { &bare[4..] } else { bare };
                let bare = bare.trim_start();
                // One quote belongs to the string, and there need not be one.
                let bare = bare.strip_prefix(['"', '\'']).unwrap_or(bare).trim_start();
                if rule.eq_ignore_ascii_case("import") && outside(bare) {
                    found.push(format!("the look ahead loads {bare}"));
                }
                State::Start
            }
            (State::AfterRule | State::Value, _) => {
                value.push(c);
                State::Value
            }
        };
    }
}

/// `sheet`: a whole style sheet, not the value of an attribute, where `@import` is nothing.
fn css(text: &str, sheet: bool, found: &mut Vec<String>) {
    if sheet {
        look_ahead(text, found);
    }
    // Firefox takes every character beyond ASCII into a name; the standard leaves some out.
    let strict: String = text.chars().map(|c| if c.is_ascii() || in_names(c) { c } else { '!' }).collect();
    for text in [text, &strict] {
        rules(&mut Parser::new(text), sheet, Inside::Other, 0, found);
    }
}

/// <https://drafts.csswg.org/css-syntax-3/#non-ascii-ident-code-point>
fn in_names(c: char) -> bool {
    matches!(u32::from(c), 0xb7 | 0xc0..=0xd6 | 0xd8..=0xf6 | 0xf8..=0x37d | 0x37f..=0x1fff | 0x200c | 0x200d | 0x203f
        | 0x2040 | 0x2070..=0x218f | 0x2c00..=0x2fef | 0x3001..=0xd7ff | 0xf900..=0xfdcf | 0xfdf0..=0xfffd | 0x10000..)
}

#[derive(Clone, Copy, PartialEq)]
enum Inside {
    Other,
    /// `url()` or `src()`.
    Address,
    /// `image()` or `image-set()`.
    Image,
}

fn rules(parser: &mut Parser, sheet: bool, inside: Inside, depth: usize, found: &mut Vec<String>) {
    // What an at-rule waits for.
    let (mut import, mut namespace) = (false, false);
    while let Ok(token) = parser.next_including_whitespace_and_comments().cloned() {
        let lower = |name: &str| name.to_ascii_lowercase();
        let mut address = |value: &str| {
            if outside(value) && !namespace {
                found.push(format!("CSS loads {value}"));
            }
        };
        let block = matches!(token, Token::ParenthesisBlock | Token::SquareBracketBlock | Token::CurlyBracketBlock);
        let next = match &token {
            Token::WhiteSpace(_) | Token::Comment(_) | Token::CDO | Token::CDC => continue,
            Token::UnquotedUrl(url) => {
                address(url);
                None
            }
            Token::QuotedString(string) if import || inside != Inside::Other => {
                address(string);
                None
            }
            Token::Function(name) => Some(match lower(name).as_str() {
                "url" | "src" => Inside::Address,
                "image" | "image-set" | "-webkit-image-set" => Inside::Image,
                "var" | "env" | "attr" | "if" | "inherit" if inside != Inside::Other => {
                    found.push(format!("CSS puts an address together with {name}"));
                    Inside::Other
                }
                _ => Inside::Other,
            }),
            _ if block => Some(inside),
            _ => None,
        };
        match &token {
            Token::AtKeyword(name) => {
                (import, namespace) = (sheet && lower(name) == "import", lower(name) == "namespace")
            }
            Token::Ident(_) if namespace => {}
            // Its address is a name, but only this one.
            _ if next.is_some() && namespace && !block => {
                let _ = parser.parse_nested_block(|inner| {
                    while inner.next().is_ok() {}
                    Ok::<_, ParseError<()>>(())
                });
                (import, namespace) = (false, false);
                continue;
            }
            _ => (import, namespace) = (false, false),
        }
        if let Some(next) = next.filter(|_| depth < 200) {
            let _ = parser.parse_nested_block(|inner| {
                rules(inner, sheet, next, depth + 1, found);
                Ok::<_, ParseError<()>>(())
            });
        }
    }
}
