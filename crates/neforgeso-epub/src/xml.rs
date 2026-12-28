// SPDX-License-Identifier: AGPL-3.0-or-later
//! Rule 7: every document is well-formed XML in UTF-8, read by kernoid's strict reader. That one refuses two things that
//! books have and that do no harm: `<!DOCTYPE html>` and processing instructions. Both are blanked out before (a wish to
//! kernoid: settings for them). In the 105 books measured on 2026-12-28 nothing else was refused.

use std::cell::Cell;

use kernoid_markup::xml::{ErrorKind, Event, Limits, Reader};

use crate::{Report, Rule};

const LIMITS: Limits = Limits { size: 64 << 20, depth: 512, attributes: 256, name: 1024 };

/// Reads a document and gives each event with its line, if asked for, to `each`. `html` allows `<!DOCTYPE html>`.
pub(crate) fn read(
    file: &str,
    bytes: &[u8],
    html: bool,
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
    let (text, sheets) = blank(text, html);
    for at in sheets {
        report.refuse(Rule::Passive, file, line(at), "a style sheet by `<?xml-stylesheet?>`, which can run code");
    }
    let stop = |report: &mut Report, error: kernoid_markup::xml::Error| {
        let what = match error.kind {
            ErrorKind::Dtd if html => "a document type other than `<!DOCTYPE html>`".into(),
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

/// Puts spaces in the place of `<!DOCTYPE html>` before the root element, and of processing instructions, so that every
/// other byte stays where it was. Also gives where an `<?xml-stylesheet?>` was.
fn blank(text: &str, html: bool) -> (String, Vec<usize>) {
    let mut bytes = text.as_bytes().to_vec();
    let mut sheets = Vec::new();
    let mut blank = |from: usize, to: usize| {
        bytes[from..to].iter_mut().filter(|byte| **byte != b'\n').for_each(|byte| *byte = b' ');
    };
    let after = |from: usize, close: &str| text[from..].find(close).map_or(text.len(), |at| from + at + close.len());
    let start = text.len() - text.trim_start_matches('\u{feff}').len();
    // The XML declaration is no processing instruction; the reader reads it.
    let declared = text[start..].strip_prefix("<?xml").is_some_and(|rest| rest.starts_with([' ', '\t', '\r', '\n']));
    let mut at = if declared { after(start, "?>") } else { start };
    let mut prolog = true;
    while let Some(next) = text[at..].find('<') {
        let from = at + next;
        let rest = &text[from..];
        at = if rest.starts_with("<!--") {
            after(from + 4, "-->")
        } else if rest.starts_with("<![CDATA[") {
            after(from, "]]>")
        } else if let Some(inside) = rest.strip_prefix("<?") {
            let to = after(from, "?>");
            let target = inside.split(|c: char| c.is_whitespace() || c == '?').next().unwrap_or_default();
            if target.eq_ignore_ascii_case("xml-stylesheet") {
                sheets.push(from);
            }
            // A second XML declaration, or one without its end, is for the reader to refuse.
            if !target.is_empty() && !target.eq_ignore_ascii_case("xml") && text[..to].ends_with("?>") {
                blank(from, to);
            }
            to
        } else if let Some(inside) = rest.strip_prefix("<!DOCTYPE") {
            let to = after(from, ">");
            let said = inside.split('>').next().unwrap_or_default();
            if html && prolog && said.starts_with([' ', '\t', '\r', '\n']) && said.trim() == "html" {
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
            close.map_or(text.len(), |(close, _)| from + close + 1)
        };
    }
    (String::from_utf8(bytes).expect("only whole tokens are replaced, by spaces"), sheets)
}

#[cfg(test)]
mod tests {
    use super::blank;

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
}
