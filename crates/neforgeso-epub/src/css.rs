// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a style sheet loads: a scanner after CSS Syntax Level 3 that knows only as much as that takes – comments, strings,
//! names and functions, each with escapes, so that `u\72l(…)` is found, too.

/// An address in a style sheet.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Loaded {
    pub url: String,
    /// Whether it is another style sheet.
    pub sheet: bool,
    /// The byte where it is.
    pub at: usize,
}

#[derive(PartialEq, Eq)]
enum Within {
    Nothing,
    Import,
    /// Names a namespace; nothing is loaded.
    Namespace,
}

/// The functions whose strings are addresses.
const LOADING: &[&str] = &["url", "src", "image", "image-set", "-webkit-image-set"];

pub(crate) fn loaded(text: &str) -> Vec<Loaded> {
    let mut scanner = Scanner { text, at: 0 };
    let (mut found, mut open, mut within) = (Vec::new(), Vec::<bool>::new(), Within::Nothing);
    while let Some(c) = scanner.peek() {
        let at = scanner.at;
        let mut take = |url: String, within: &Within| {
            if *within != Within::Namespace {
                found.push(Loaded { url, sheet: *within == Within::Import, at });
            }
        };
        match c {
            '/' if text[at..].starts_with("/*") => {
                scanner.at = text[at + 2..].find("*/").map_or(text.len(), |end| at + end + 4);
            }
            '"' | '\'' => {
                let string = scanner.string(c);
                if open.contains(&true) || within == Within::Import && open.is_empty() {
                    take(string, &within);
                }
            }
            '@' => {
                scanner.at += 1;
                within = match scanner.name().to_ascii_lowercase().as_str() {
                    "import" => Within::Import,
                    "namespace" => Within::Namespace,
                    _ => Within::Nothing,
                };
            }
            '(' => {
                scanner.at += 1;
                open.push(false);
            }
            ')' => {
                scanner.at += 1;
                open.pop();
            }
            ';' | '{' | '}' => {
                scanner.at += 1;
                within = Within::Nothing;
            }
            c if is_name(c) || c == '\\' => {
                let name = scanner.name().to_ascii_lowercase();
                if scanner.peek() != Some('(') {
                    continue;
                }
                scanner.at += 1;
                if name == "url" {
                    scanner.skip_spaces();
                    if !matches!(scanner.peek(), Some('"' | '\'')) {
                        let url = scanner.until(|c| c == ')');
                        scanner.at = (scanner.at + 1).min(text.len());
                        take(url.trim().to_owned(), &within);
                        continue;
                    }
                }
                open.push(LOADING.contains(&name.as_str()));
            }
            c => scanner.at += c.len_utf8(),
        }
    }
    found
}

fn is_name(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_' || !c.is_ascii()
}

struct Scanner<'a> {
    text: &'a str,
    at: usize,
}

impl Scanner<'_> {
    fn peek(&self) -> Option<char> {
        self.text[self.at..].chars().next()
    }

    fn skip_spaces(&mut self) {
        let rest = &self.text[self.at..];
        self.at += rest.len() - rest.trim_ascii_start().len();
    }

    /// Reads on, escapes resolved, up to a character that `stop`s, which stays.
    fn until(&mut self, stop: impl Fn(char) -> bool) -> String {
        let mut out = String::new();
        while let Some(c) = self.peek() {
            if c == '\\' {
                self.at += 1;
                out.extend(self.escape());
            } else if stop(c) {
                break;
            } else {
                self.at += c.len_utf8();
                out.push(c);
            }
        }
        out
    }

    fn name(&mut self) -> String {
        self.until(|c| !is_name(c))
    }

    fn string(&mut self, quote: char) -> String {
        self.at += 1;
        let string = self.until(|c| c == quote || c == '\n');
        self.at = (self.at + 1).min(self.text.len());
        string
    }

    /// What follows a backslash.
    fn escape(&mut self) -> Option<char> {
        let rest = &self.text[self.at..];
        let digits = rest.bytes().take(6).take_while(u8::is_ascii_hexdigit).count();
        if digits == 0 {
            let c = rest.chars().next()?;
            self.at += c.len_utf8();
            // In a string, it continues on the next line.
            return (c != '\n').then_some(c);
        }
        self.at += digits;
        // One space after it belongs to it.
        if let Some(space) = self.peek().filter(char::is_ascii_whitespace) {
            self.at += space.len_utf8();
        }
        let code = u32::from_str_radix(&rest[..digits], 16).unwrap_or(0);
        Some(char::from_u32(code).filter(|c| *c != '\0').unwrap_or('\u{fffd}'))
    }
}

#[cfg(test)]
mod tests {
    use super::loaded;

    #[test]
    fn everything_that_is_loaded() {
        let urls = |text: &str| loaded(text).into_iter().map(|one| (one.url, one.sheet)).collect::<Vec<_>>();
        let one = |text: &str, url: &str, sheet: bool| assert_eq!(urls(text), [(url.to_owned(), sheet)], "{text}");
        one("a { background: url( x.png ) }", "x.png", false);
        one("a { background: URL('x)y.png') }", "x)y.png", false);
        one(r"a { background: u\72l(x.png) }", "x.png", false);
        one(r"a { background: \000075 rl(x.png) }", "x.png", false);
        one(r"a { background: url(\68ttp://x) }", "http://x", false);
        one("a { background: image-set('x.png' 1x) }", "x.png", false);
        one("a { background: -webkit-image-set(url(x.png) 1x) }", "x.png", false);
        one("@import 'x.css' screen;", "x.css", true);
        one("@import url(x.css);", "x.css", true);
        one(r"@\69mport 'x.css';", "x.css", true);
        one("@import/**/\"x.css\"; a { content: 'http://no' }", "x.css", true);
        one("a { background: url(x.png", "x.png", false);
        for nothing in [
            "a { content: 'url(http://x)' }",
            "/* url(http://x) */",
            "@namespace epub 'http://www.idpf.org/2007/ops';",
            "@namespace url(http://www.w3.org/1999/xhtml);",
            "a[href^='http://'] { color: red }",
            "\\",
            "@",
            "'",
            "/*",
        ] {
            assert_eq!(urls(nothing), [], "{nothing}");
        }
        assert_eq!(loaded("a\n{ b: url(x) }")[0].at, 7);
    }
}
