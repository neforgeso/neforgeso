// SPDX-License-Identifier: AGPL-3.0-or-later
//! Rules 4, 5 and 6 inside the documents: links lead somewhere, nothing runs, nothing is loaded from elsewhere.

use std::collections::{BTreeMap, BTreeSet};

use kernoid_codec::percent;
use kernoid_markup::xml::{Event, Tag};

use crate::{
    Files, Report, Rule, css,
    package::{Kind, Package},
    xml,
};

const SVG: &str = "http://www.w3.org/2000/svg";
const MATHML: &str = "http://www.w3.org/1998/Math/MathML";

/// Elements that run something, embed something foreign, send something or change where addresses lead.
const ACTIVE: &[&str] = &[
    "applet", "base", "button", "canvas", "embed", "form", "frame", "frameset", "iframe", "input", "object", "script",
    "select", "textarea", "video",
];

/// What an address is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Use {
    /// A reader follows it by hand: it may lead out of the book.
    Link,
    /// Shown or played with the page.
    Load,
    /// As `Load`, but it may load more itself.
    Sheet,
}

/// A link to a place inside a file.
struct Target {
    from: String,
    line: Option<usize>,
    to: String,
    fragment: String,
}

struct Checker<'a> {
    files: &'a Files,
    report: &'a mut Report,
    targets: Vec<Target>,
    ids: BTreeMap<String, BTreeSet<String>>,
}

pub(crate) fn check(files: &Files, package: &Package, report: &mut Report) {
    let mut checker = Checker { files, report, targets: Vec::new(), ids: BTreeMap::new() };
    for (file, kind) in &package.files {
        let nav = package.nav.as_ref() == Some(file);
        match kind {
            Kind::Chapter | Kind::Svg | Kind::Overlay => checker.document(file, *kind, nav),
            Kind::Css => match std::str::from_utf8(&files[file]) {
                Ok(text) => checker.sheet(file, text, &|at| Some(1 + text[..at].matches('\n').count())),
                Err(_) => checker.report.refuse(Rule::Xml, file, None, "not UTF-8"),
            },
            Kind::Other => {}
        }
    }
    // Only now every id is known. A reader gets to the right file even so, so this is a hint.
    for Target { from, line, to, fragment } in &checker.targets {
        if checker.ids.get(to).is_some_and(|ids| !ids.contains(fragment)) {
            checker.report.hint(Rule::Order, from, *line, format!("there is no place {fragment:?} in {to}"));
        }
    }
}

impl Checker<'_> {
    fn document(&mut self, file: &str, kind: Kind, nav: bool) {
        // The text of a `<style>`, and where it begins.
        let mut style: Option<(String, Option<usize>)> = None;
        let mut contents = false;
        self.ids.insert(file.to_owned(), BTreeSet::new());
        // Taken out for the time of reading, as the closure needs the rest of `self`.
        let mut report = std::mem::take(self.report);
        xml::read(file, &self.files[file], kind == Kind::Chapter, &mut report, |report, event, line| {
            std::mem::swap(self.report, report);
            match event {
                Event::Start(tag) | Event::Empty(tag) => {
                    contents |= tag.local == "nav"
                        && tag.attributes.iter().any(|one| {
                            one.prefix == "epub"
                                && one.local == "type"
                                && one.value.split_whitespace().any(|word| word == "toc")
                        });
                    self.element(file, tag, line(tag.span.start));
                    if tag.local.eq_ignore_ascii_case("style") && matches!(event, Event::Start(_)) {
                        style = Some((String::new(), line(tag.span.start)));
                    }
                }
                Event::Text(text) => {
                    if let Some((style, _)) = &mut style {
                        style.push_str(&text.text);
                    }
                }
                Event::End(end) if end.local.eq_ignore_ascii_case("style") => {
                    if let Some((text, line)) = style.take() {
                        self.sheet(file, &text, &|_| line);
                    }
                }
                _ => {}
            }
            std::mem::swap(self.report, report);
        });
        *self.report = report;
        if nav && !contents {
            self.report.refuse(Rule::Package, file, None, "it has no `<nav epub:type=\"toc\">`, the table of contents");
        }
    }

    fn element(&mut self, file: &str, tag: &Tag, line: Option<usize>) {
        // Read as HTML, upper and lower case would be the same.
        let name = tag.local.to_ascii_lowercase();
        if ACTIVE.contains(&name.as_str()) {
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
                "http-equiv" if name == "meta" && value.trim().eq_ignore_ascii_case("refresh") => {
                    self.report.refuse(
                        Rule::Passive,
                        file,
                        line,
                        "`<meta http-equiv=\"refresh\">` leads away by itself",
                    );
                }
                "attributename" if value.trim().to_ascii_lowercase().ends_with("href") => {
                    self.report.refuse(Rule::Passive, file, line, "an animation that changes a link");
                }
                "ping" if bare => {
                    self.report.refuse(Rule::Local, file, line, "`ping` tells a server who follows a link");
                }
                "style" if bare => self.sheet(file, value, &|_| line),
                "href" => {
                    let usage = match name.as_str() {
                        "a" | "area" => Use::Link,
                        _ if tag.namespace == MATHML => Use::Link,
                        "link" => match loads(tag.attribute("rel").unwrap_or_default()) {
                            Some(usage) => usage,
                            // Only says something, as `license`.
                            None => Use::Link,
                        },
                        _ => Use::Load,
                    };
                    self.address(file, line, value, usage);
                }
                "src" | "poster" | "background" | "altimg" | "textref" => self.address(file, line, value, Use::Load),
                "srcset" | "imagesrcset" => {
                    srcset(value).iter().for_each(|url| self.address(file, line, url, Use::Load));
                }
                local if local == "id" || local == "name" && name == "a" => {
                    self.ids.get_mut(file).map(|ids| ids.insert(value.to_owned()));
                }
                _ if tag.namespace == SVG && value.contains('(') => self.sheet(file, value, &|_| line),
                _ => {}
            }
        }
        if name == "img" && tag.attribute("alt").is_none() {
            self.report.hint(Rule::Files, file, line, "a picture without a description (`alt`)");
        }
    }

    fn sheet(&mut self, file: &str, text: &str, line: &dyn Fn(usize) -> Option<usize>) {
        for one in css::loaded(text) {
            self.address(file, line(one.at), &one.url, if one.sheet { Use::Sheet } else { Use::Load });
        }
    }

    fn address(&mut self, file: &str, line: Option<usize>, written: &str, usage: Use) {
        // As browsers read it: no line breaks and tabs, no control characters around it, and `\` is `/`.
        let url: String = written.chars().filter(|c| !matches!(c, '\t' | '\n' | '\r')).collect();
        let url = url.trim_matches(|c: char| c <= ' ');
        let shown: String = url.chars().take(80).collect();
        if let Some(scheme) = scheme(url) {
            let runs = matches!(scheme.as_str(), "javascript" | "vbscript");
            let inside = matches!(scheme.as_str(), "data" | "file" | "blob" | "filesystem");
            if runs || usage == Use::Link && inside {
                self.report.refuse(Rule::Passive, file, line, format!("a link with `{scheme}:` is not allowed"));
            } else if usage != Use::Link && !(usage == Use::Load && scheme == "data" && harmless_data(url)) {
                self.report.refuse(Rule::Local, file, line, format!("{shown:?} would be loaded from outside the book"));
            }
            return;
        }
        if url.replace('\\', "/").starts_with("//") {
            if usage != Use::Link {
                self.report.refuse(Rule::Local, file, line, format!("{shown:?} would be loaded from outside the book"));
            }
            return;
        }
        let to = resolve(file, url);
        let Some(to) = to.filter(|to| self.files.contains_key(to)) else {
            self.report.refuse(Rule::Order, file, line, format!("{shown:?} leads to no file of the book"));
            return;
        };
        if let Some((_, fragment)) = url.split_once('#')
            && usage == Use::Link
            && !fragment.is_empty()
            // Other ways to name a place than an id.
            && !fragment.contains(['(', '='])
        {
            let fragment = String::from_utf8_lossy(&percent::decode(fragment)).into_owned();
            self.targets.push(Target { from: file.into(), line, to, fragment });
        }
    }
}

/// Whether a `<link>` with this `rel` loads something, and what. What has no such word only says something.
fn loads(rel: &str) -> Option<Use> {
    let rel = rel.to_ascii_lowercase();
    let mut words = rel.split_ascii_whitespace();
    if words.clone().any(|word| word == "stylesheet") {
        return Some(Use::Sheet);
    }
    let loading = |word: &str| {
        word.contains("icon")
            || word.contains("load")
            || word.starts_with("pre")
            || word.starts_with("dns-")
            || word == "manifest"
    };
    words.any(|word| !word.contains(':') && loading(word) && word != "prev").then_some(Use::Load)
}

/// Data written into the address itself, of a kind that can load and run nothing.
fn harmless_data(url: &str) -> bool {
    let data = url[5..].trim_start().to_ascii_lowercase();
    ["image/", "font/", "audio/", "application/font", "application/x-font", "application/vnd.ms-opentype"]
        .iter()
        .any(|kind| data.starts_with(kind))
}

fn scheme(url: &str) -> Option<String> {
    let (scheme, _) = url.split_once(':')?;
    let word = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b));
    word.then(|| scheme.to_ascii_lowercase())
}

/// The addresses in a `srcset`: each up to a space, with a comma after its size.
fn srcset(value: &str) -> Vec<&str> {
    let (mut found, mut rest) = (Vec::new(), value);
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ',');
        if rest.is_empty() {
            return found;
        }
        let end = rest.find(|c: char| c.is_ascii_whitespace()).unwrap_or(rest.len());
        let url = &rest[..end];
        found.push(url.trim_end_matches(','));
        rest = &rest[end..];
        if !url.ends_with(',') {
            rest = rest.find(',').map_or("", |comma| &rest[comma..]);
        }
    }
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
    let mut path: Vec<String> = from.split('/').map(str::to_owned).collect();
    path.pop();
    for part in url.split('/') {
        let part = String::from_utf8(percent::decode(part)).ok()?;
        match part.as_str() {
            "." => {}
            ".." => drop(path.pop()?),
            part if part.contains('/') => return None,
            part => path.push(part.to_owned()),
        }
    }
    Some(path.join("/"))
}

#[cfg(test)]
mod tests {
    use super::{Use, loads, resolve, srcset};

    #[test]
    fn addresses() {
        let to = |url| resolve("a/b/c.xhtml", url);
        assert_eq!(to("d%20e.png?x#y").as_deref(), Some("a/b/d e.png"));
        assert_eq!(to("../d.png").as_deref(), Some("a/d.png"));
        assert_eq!(to("%2e%2E/./d.png").as_deref(), Some("a/d.png"));
        assert_eq!(to("#x").as_deref(), Some("a/b/c.xhtml"));
        for out in ["../../../d", "/a/b/c.xhtml", "x%2Fy", "https:x", "\\x"] {
            assert_eq!(to(out), None, "{out}");
        }
        assert_eq!(srcset("a.png 1x, b,c.png 2x,d.png"), ["a.png", "b,c.png", "d.png"]);
        assert_eq!(srcset("data:image/png;base64,AA== 1x, , b.png,"), ["data:image/png;base64,AA==", "b.png"]);
        assert_eq!(loads("alternate StyleSheet"), Some(Use::Sheet));
        for rel in ["icon", "shortcut icon", "apple-touch-icon", "preload", "modulepreload", "prefetch", "dns-prefetch"]
        {
            assert_eq!(loads(rel), Some(Use::Load), "{rel}");
        }
        for rel in ["license", "prev", "cc:license", "dcterms:isPartOf", ""] {
            assert_eq!(loads(rel), None, "{rel}");
        }
    }
}
