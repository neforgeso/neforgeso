// SPDX-License-Identifier: AGPL-3.0-or-later
//! Rule 7: every document is well-formed XML in UTF-8, read by kernoid's strict reader. That one refuses two things that
//! books have and that do no harm: `<!DOCTYPE html>` and processing instructions. Both are blanked out before (a wish to
//! kernoid: settings for them). In the 105 books measured on 2026-12-28 nothing else was refused.
//!
//! Chapters are also read as HTML by some programs. What the two would read differently is refused here, as far as it
//! concerns processing instructions, and otherwise in `content`.

use std::cell::Cell;

use kernoid_markup::xml::{ErrorKind, Event, Limits, Reader, is_xml_char};

use crate::{Report, Rule};

const LIMITS: Limits = Limits { size: 64 << 20, depth: 512, attributes: 256, name: 1024 };

/// The longest name of a namespace, in bytes. kernoid copies it for every element and attribute, so a long one would fill
/// the memory (a wish to kernoid: share it, or a limit). The longest in the 105 books has 47.
const MAX_NAMESPACE: usize = 256;

/// Reads a document and gives each event with its line, if asked for, to `each`. `chapter` allows `<!DOCTYPE html>`.
pub(crate) fn read(
    file: &str,
    bytes: &[u8],
    chapter: bool,
    report: &mut Report,
    mut each: impl FnMut(&mut Report, &Event, &dyn Fn(usize) -> Option<usize>),
) {
    // Asked for at almost every element: counted on from the place before, not from the start each time.
    let before = Cell::new((0, 1));
    let line = |at: usize| {
        let at = at.min(bytes.len());
        let (from, line) = if at < before.get().0 { (0, 1) } else { before.get() };
        let line = line + bytes[from..at].iter().filter(|byte| **byte == b'\n').count();
        before.set((at, line));
        Some(line)
    };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return report.refuse(Rule::Xml, file, None, "not UTF-8");
    };
    let blanked = blank(text, chapter, &mut |rule, at, what| report.refuse(rule, file, line(at), what));
    let Some(text) = blanked else { return };
    let stop = |report: &mut Report, error: kernoid_markup::xml::Error| {
        let what = match error.kind {
            ErrorKind::Dtd if chapter => "a document type other than `<!DOCTYPE html>`".into(),
            kind => kind.to_string(),
        };
        report.refuse(Rule::Xml, file, line(error.position), what);
    };
    let mut reader = match Reader::new(&text, LIMITS) {
        Ok(reader) => reader,
        Err(error) => return stop(report, error),
    };
    loop {
        match reader.next_event() {
            Ok(Event::Eof) => return,
            Ok(event) => each(report, &event, &line),
            Err(error) => return stop(report, error),
        }
    }
}

fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

/// The attributes of a tag as they are written, up to the first that is not well-formed.
pub(crate) fn attributes(tag: &str) -> impl Iterator<Item = (&str, &str)> {
    let mut rest = tag.find(is_space).map_or("", |at| &tag[at..]);
    std::iter::from_fn(move || {
        let (name, after) = rest.split_once('=')?;
        let after = after.trim_start_matches(is_space);
        let quote = after.chars().next().filter(|c| matches!(c, '"' | '\''))?;
        let (value, after) = after[1..].split_once(quote)?;
        rest = after;
        Some((name.trim_matches(is_space), value))
    })
}

/// Puts spaces in the place of `<!DOCTYPE html>` before the root element, and of processing instructions, so that every
/// other byte stays where it was. What is no such instruction in well-formed XML stays, for the reader to refuse.
/// `None` if the reader must not see the text at all.
fn blank(text: &str, chapter: bool, refuse: &mut dyn FnMut(Rule, usize, &str)) -> Option<String> {
    let mut bytes = text.as_bytes().to_vec();
    let mut blank = |from: usize, to: usize| {
        bytes[from..to].iter_mut().filter(|byte| **byte != b'\n').for_each(|byte| *byte = b' ');
    };
    let after = |from: usize, close: &str| text[from..].find(close).map_or(text.len(), |at| from + at + close.len());
    let start = text.len() - text.trim_start_matches('\u{feff}').len();
    // The XML declaration is no processing instruction; the reader reads it.
    let declared = text[start..].strip_prefix("<?xml").is_some_and(|rest| rest.starts_with(is_space));
    let mut at = if declared { after(start, "?>") } else { start };
    let mut prolog = true;
    while let Some(next) = text[at..].find('<') {
        let from = at + next;
        let rest = &text[from..];
        at = if rest.starts_with("<!--") {
            after(from + 4, "-->")
        } else if rest.starts_with("<![CDATA[") {
            after(from, "]]>")
        } else if rest.starts_with("<?") {
            let to = after(from + 2, "?>");
            if let Some(inside) = text[from + 2..to].strip_suffix("?>") {
                let target = inside.split(is_space).next().unwrap_or_default();
                if target.eq_ignore_ascii_case("xml-stylesheet") {
                    refuse(Rule::Passive, from, "a style sheet by `<?xml-stylesheet?>`, which can run code");
                }
                if chapter && inside.contains('>') {
                    refuse(Rule::Xml, from, "a processing instruction with `>` in it, where it would end in HTML");
                }
                // A second XML declaration is for the reader to refuse.
                if is_target(target) && !target.eq_ignore_ascii_case("xml") && inside.chars().all(is_xml_char) {
                    blank(from, to);
                }
            }
            to
        } else if let Some(inside) = rest.strip_prefix("<!DOCTYPE") {
            let to = after(from, ">");
            let said = inside.split('>').next().unwrap_or_default();
            if chapter && prolog && said.starts_with(is_space) && said.trim_matches(is_space) == "html" {
                blank(from, to);
            }
            // Only one.
            prolog = false;
            to
        } else {
            prolog = false;
            let mut quote = None;
            let close = rest.char_indices().find(|(_, c)| {
                match (quote, c) {
                    (Some(open), c) if open == *c => quote = None,
                    (None, '"' | '\'') => quote = Some(*c),
                    (None, '>') => return true,
                    _ => {}
                }
                false
            });
            let to = close.map_or(text.len(), |(close, _)| from + close + 1);
            let tag = &text[from..to];
            if tag.contains("xmlns")
                && attributes(tag).any(|(name, value)| name.starts_with("xmlns") && value.len() > MAX_NAMESPACE)
            {
                refuse(Rule::Xml, from, &format!("the name of a namespace is longer than {MAX_NAMESPACE} bytes"));
                return None;
            }
            to
        };
    }
    Some(String::from_utf8(bytes).expect("only whole tokens are replaced, by spaces"))
}

/// Whether a processing instruction may begin with this name; kernoid's test for names is not public. Names beyond ASCII
/// are left to the reader, which refuses the instruction.
fn is_target(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::attributes;

    fn blank(text: &str, chapter: bool) -> (String, Vec<usize>) {
        let mut refused = Vec::new();
        let text = super::blank(text, chapter, &mut |_, at, _| refused.push(at));
        (text.unwrap_or_default(), refused)
    }

    #[test]
    fn only_what_does_no_harm_is_blanked() {
        let same = |text: &str| assert_eq!(blank(text, true).0, text);
        assert_eq!(
            blank("<?xml version='1.0'?>\n<!DOCTYPE\nhtml><a/>", true).0,
            "<?xml version='1.0'?>\n         \n     <a/>"
        );
        assert_eq!(blank("\u{feff}<a>ä<?x ü?>ö</a>", true).0, "\u{feff}<a>ä        ö</a>");
        same("<!DOCTYPE html PUBLIC \"x\" \"y\"><a/>");
        same("<!DOCTYPE html [<!ENTITY a \"b\">]><a/>");
        same("<!DOCTYPE htmlx><a/>");
        same("<!DOCTYPE html\u{a0}><a/>");
        same("<a><?1 x?><?x \u{1}?><?x+y?><??></a>");
        same("<a><!DOCTYPE html></a>");
        same("<a/><?xml version='1.0'?>");
        same("<!-- <?x?> --><a><![CDATA[<?x?>]]></a>");
        // In an attribute it would hide what is no XML.
        same("<a b=\"<?x\" c=\"?>\"/>");
        assert_eq!(blank("<!DOCTYPE html><!DOCTYPE html><a/>", true).0, "               <!DOCTYPE html><a/>");
        assert_eq!(blank("<!DOCTYPE html><a/>", false).0, "<!DOCTYPE html><a/>");
        assert_eq!(blank("<?xml-stylesheet href='a'?><a/>", true).1, [0]);
        ["<?", "<?x", "<!DOCTYPE", "<a b='", "<!--", "<", ""].into_iter().for_each(same);
    }

    #[test]
    fn attributes_as_written() {
        let all = |tag| attributes(tag).collect::<Vec<_>>();
        assert_eq!(all("<a b = 'x=\"1' \n c=\"&gt;>\"/>"), [("b", "x=\"1"), ("c", "&gt;>")]);
        assert_eq!(all("<a/>"), []);
        assert_eq!(all("<a b='1' c d='2'>"), [("b", "1"), ("c d", "2")]);
        assert_eq!(all("<a b='1"), []);
    }
}
