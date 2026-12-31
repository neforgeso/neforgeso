// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a style sheet loads. The tokens are read as CSS Syntax Level 3 says (3.3 and 4.3), so that this reader and those
//! that show the book agree on where a string or an address ends. Of the grammar above them it knows only what loading
//! takes: at-rules, functions and brackets.

use std::borrow::Cow;

/// Something in a style sheet that matters.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Found {
    /// An address, and whether it is that of another style sheet.
    Address(String, bool),
    /// An address that cannot be checked, and why.
    Unclear(String),
    /// Another encoding than UTF-8.
    Encoding(String),
}

/// The functions whose strings are addresses.
const LOADING: &[&str] = &["url", "src", "image", "image-set", "-webkit-image-set"];

/// The functions that may stand within those. Others, such as `var()`, could bring an address from elsewhere.
const HARMLESS: &[&str] = &["type", "format", "tech", "calc", "rgb", "rgba", "hsl", "hsla"];

/// What an at-rule before says about the next string or address.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Expects {
    Nothing,
    Import,
    /// The name of a namespace; nothing is loaded.
    Namespace,
    Encoding,
}

/// A bracket or function that is open.
#[derive(Clone, Copy)]
struct Open {
    close: char,
    /// Whether strings in it are addresses, and whether they are those of style sheets.
    addresses: bool,
    sheet: bool,
    /// Whether it is, or is somewhere within, a function that loads.
    loading: bool,
}

/// Which characters beyond ASCII belong to names has changed: once all did, now some do not, as the no-break space. A
/// style sheet with one of those has to be read both ways (`all`).
pub(crate) fn ambiguous(text: &str) -> bool {
    text.chars().any(|c| is_name(c, true) != is_name(c, false))
}

/// Reads a style sheet and gives `each` thing that matters, with its line, counted from 1.
pub(crate) fn read(text: &str, all: bool, mut each: impl FnMut(usize, Found)) {
    let text = preprocess(text);
    let mut tokens = Tokens { text: &text, at: 0, all };
    let (mut line, mut counted) = (1, 0);
    let (mut open, mut expects) = (Vec::<Open>::new(), Expects::Nothing);
    loop {
        let at = tokens.at;
        let Some(token) = tokens.next() else { return };
        let mut found = |found| {
            line += text[counted..at].matches('\n').count();
            counted = at;
            each(line, found);
        };
        let inside = open.last().copied();
        let push = |open: &mut Vec<Open>, close| {
            let new = Open { close, addresses: false, sheet: false, loading: false };
            open.push(Open { close, ..inside.unwrap_or(new) });
        };
        let before = std::mem::replace(&mut expects, Expects::Nothing);
        match token {
            Token::Space => expects = before,
            // `@namespace prefix "…"`
            Token::Name if before == Expects::Namespace => expects = before,
            Token::At(name) => {
                expects = match name.as_str() {
                    "import" => Expects::Import,
                    // Anywhere else it is no such rule.
                    "namespace" if open.is_empty() => Expects::Namespace,
                    "charset" => Expects::Encoding,
                    _ => Expects::Nothing,
                }
            }
            Token::String(string) => match before {
                Expects::Import => found(Found::Address(string, true)),
                Expects::Encoding if !string.eq_ignore_ascii_case("utf-8") => found(Found::Encoding(string)),
                Expects::Encoding | Expects::Namespace => {}
                Expects::Nothing => {
                    if let Some(inside) = inside.filter(|inside| inside.addresses) {
                        found(Found::Address(string, inside.sheet));
                    }
                }
            },
            Token::Address(url) if before != Expects::Namespace => {
                found(Found::Address(url, before == Expects::Import));
            }
            Token::BadAddress => found(Found::Unclear("an address in `url(…)` that is not valid".into())),
            Token::Function(name) => {
                let loads = LOADING.contains(&name.as_str());
                let within = inside.is_some_and(|inside| inside.loading);
                if within && !loads && !HARMLESS.contains(&name.as_str()) && !name.ends_with("gradient") {
                    let name: String = name.chars().take(80).collect();
                    found(Found::Unclear(format!("an address put together with `{name}()`, which cannot be checked")));
                }
                open.push(Open {
                    close: ')',
                    addresses: loads && before != Expects::Namespace,
                    sheet: before == Expects::Import,
                    loading: loads || within,
                });
            }
            Token::Other('(') => push(&mut open, ')'),
            Token::Other('[') => push(&mut open, ']'),
            Token::Other('{') => push(&mut open, '}'),
            // One that closes nothing is passed over, as browsers do.
            Token::Other(c) if inside.is_some_and(|inside| inside.close == c) => drop(open.pop()),
            Token::Address(_) | Token::BadString | Token::Name | Token::Other(_) => {}
        }
    }
}

/// The at-rules at the beginning, up to each `;`, as browsers look for `@import` before they really read the style sheet:
/// they know no strings then, and no comments within a rule. What they find so, they load. Gives each with its line.
pub(crate) fn hasty(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let (mut at, mut line, mut counted) = (0, 1, 0);
    std::iter::from_fn(move || {
        loop {
            let rest = &text[at..];
            let mut two = rest.chars();
            match (two.next()?, two.next()) {
                (c, _) if c.is_ascii_whitespace() => at += 1,
                ('/', Some('*')) => at += 4 + rest[2..].find("*/")?,
                ('@', Some(c)) if c.is_ascii_alphabetic() => {
                    // Not every `{` ends the search, so none does here.
                    let end = rest.find(';').unwrap_or(rest.len());
                    line += text[counted..at].matches('\n').count();
                    counted = at;
                    at = (at + end + 1).min(text.len());
                    return Some((line, &rest[..end]));
                }
                // Both are passed over.
                ('/' | '@', Some(c)) => at += 1 + c.len_utf8(),
                _ => return None,
            }
        }
    })
}

/// 3.3, except that a form feed stays, so that the lines are those an editor shows; it counts as a new line all the same.
fn preprocess(text: &str) -> Cow<'_, str> {
    if text.contains(['\r', '\0']) {
        text.replace("\r\n", "\n").replace('\r', "\n").replace('\0', "\u{fffd}").into()
    } else {
        text.into()
    }
}

enum Token {
    Space,
    /// A name, a number or a `#…`; which one does not matter.
    Name,
    /// The names of at-rules and functions are in lower case.
    At(String),
    Function(String),
    String(String),
    BadString,
    /// `url(…)` without quotes.
    Address(String),
    BadAddress,
    Other(char),
}

struct Tokens<'a> {
    text: &'a str,
    at: usize,
    /// Whether every character beyond ASCII belongs to names.
    all: bool,
}

fn is_line(c: char) -> bool {
    matches!(c, '\n' | '\u{c}')
}

fn is_space(c: char) -> bool {
    is_line(c) || matches!(c, ' ' | '\t')
}

fn is_name(c: char, all: bool) -> bool {
    match c {
        'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' => true,
        _ if c.is_ascii() => false,
        _ => {
            all || matches!(c,
                '\u{b7}' | '\u{c0}'..='\u{d6}' | '\u{d8}'..='\u{f6}' | '\u{f8}'..='\u{37d}' | '\u{37f}'..='\u{1fff}'
                | '\u{200c}' | '\u{200d}' | '\u{203f}' | '\u{2040}' | '\u{2070}'..='\u{218f}' | '\u{2c00}'..='\u{2fef}'
                | '\u{3001}'..='\u{d7ff}' | '\u{f900}'..='\u{fdcf}' | '\u{fdf0}'..='\u{fffd}' | '\u{10000}'..)
        }
    }
}

impl Tokens<'_> {
    /// The character `ahead` bytes further on; the bytes between have to be ASCII.
    fn peek(&self, ahead: usize) -> Option<char> {
        self.text.get(self.at + ahead..)?.chars().next()
    }

    fn digit(&self, ahead: usize) -> bool {
        self.peek(ahead).is_some_and(|c| c.is_ascii_digit())
    }

    /// 4.3.8
    fn starts_escape(&self, ahead: usize) -> bool {
        self.peek(ahead) == Some('\\') && !self.peek(ahead + 1).is_some_and(is_line)
    }

    /// 4.3.9
    fn starts_name(&self, ahead: usize) -> bool {
        let first = |c: char| is_name(c, self.all) && !c.is_ascii_digit() && c != '-';
        match self.peek(ahead) {
            Some('-') => self.peek(ahead + 1).is_some_and(|c| c == '-' || first(c)) || self.starts_escape(ahead + 1),
            Some(c) => first(c) || self.starts_escape(ahead),
            None => false,
        }
    }

    /// 4.3.10
    fn starts_number(&self) -> bool {
        let sign = usize::from(matches!(self.peek(0), Some('+' | '-')));
        self.digit(sign) || self.peek(sign) == Some('.') && self.digit(sign + 1)
    }

    /// 4.3.1
    fn next(&mut self) -> Option<Token> {
        let c = self.peek(0)?;
        let rest = &self.text[self.at..];
        if let Some(rest) = rest.strip_prefix("/*") {
            self.at = rest.find("*/").map_or(self.text.len(), |end| self.at + end + 4);
            return Some(Token::Space);
        }
        if is_space(c) {
            self.skip_spaces();
            return Some(Token::Space);
        }
        if matches!(c, '"' | '\'') {
            return Some(self.string(c));
        }
        if self.starts_number() {
            self.number();
            return Some(Token::Name);
        }
        // Tokens of their own, but nothing depends on them.
        if let Some(mark) = ["<!--", "-->"].into_iter().find(|mark| rest.starts_with(mark)) {
            self.at += mark.len();
            return Some(Token::Space);
        }
        if c == '#' && (self.peek(1).is_some_and(|c| is_name(c, self.all)) || self.starts_escape(1)) {
            self.at += 1;
            self.name();
            return Some(Token::Name);
        }
        if c == '@' && self.starts_name(1) {
            self.at += 1;
            return Some(Token::At(self.name().to_ascii_lowercase()));
        }
        if self.starts_name(0) {
            return Some(self.named());
        }
        self.at += c.len_utf8();
        Some(Token::Other(c))
    }

    fn skip_spaces(&mut self) {
        let rest = &self.text[self.at..];
        self.at += rest.len() - rest.trim_start_matches(is_space).len();
    }

    /// 4.3.3, with the unit.
    fn number(&mut self) {
        let digits = |tokens: &mut Self| {
            while tokens.digit(0) {
                tokens.at += 1;
            }
        };
        self.at += usize::from(matches!(self.peek(0), Some('+' | '-')));
        digits(self);
        if self.peek(0) == Some('.') && self.digit(1) {
            self.at += 1;
            digits(self);
        }
        if matches!(self.peek(0), Some('e' | 'E')) {
            let sign = usize::from(matches!(self.peek(1), Some('+' | '-')));
            if self.digit(1 + sign) {
                self.at += 1 + sign;
                digits(self);
            }
        }
        if self.starts_name(0) {
            self.name();
        }
    }

    /// 4.3.4
    fn named(&mut self) -> Token {
        let name = self.name().to_ascii_lowercase();
        if self.peek(0) != Some('(') {
            return Token::Name;
        }
        self.at += 1;
        if name == "url" {
            self.skip_spaces();
            if !matches!(self.peek(0), Some('"' | '\'')) {
                return self.address();
            }
        }
        Token::Function(name)
    }

    /// 4.3.5
    fn string(&mut self, quote: char) -> Token {
        self.at += 1;
        let mut out = String::new();
        while let Some(c) = self.peek(0) {
            if is_line(c) {
                return Token::BadString;
            }
            self.at += c.len_utf8();
            match c {
                '\\' => match self.peek(0) {
                    // It goes on in the next line.
                    Some(line) if is_line(line) => self.at += 1,
                    Some(_) => out.push(self.escape()),
                    None => {}
                },
                c if c == quote => break,
                c => out.push(c),
            }
        }
        Token::String(out)
    }

    /// 4.3.6, after the white space.
    fn address(&mut self) -> Token {
        let mut out = String::new();
        while let Some(c) = self.peek(0) {
            if self.starts_escape(0) {
                self.at += 1;
                out.push(self.escape());
                continue;
            }
            if is_space(c) {
                self.skip_spaces();
                if self.peek(0).is_some_and(|c| c != ')') {
                    return self.bad_address();
                }
                continue;
            }
            if matches!(c, '"' | '\'' | '(' | '\\' | '\0'..='\u{8}' | '\u{b}' | '\u{e}'..='\u{1f}' | '\u{7f}') {
                return self.bad_address();
            }
            self.at += c.len_utf8();
            if c == ')' {
                break;
            }
            out.push(c);
        }
        Token::Address(out)
    }

    /// 4.3.14
    fn bad_address(&mut self) -> Token {
        while let Some(c) = self.peek(0) {
            let escaped = self.starts_escape(0);
            self.at += c.len_utf8();
            if escaped {
                self.escape();
            } else if c == ')' {
                break;
            }
        }
        Token::BadAddress
    }

    /// 4.3.12
    fn name(&mut self) -> String {
        let mut out = String::new();
        while let Some(c) = self.peek(0) {
            if is_name(c, self.all) {
                self.at += c.len_utf8();
                out.push(c);
            } else if self.starts_escape(0) {
                self.at += 1;
                out.push(self.escape());
            } else {
                break;
            }
        }
        out
    }

    /// 4.3.7: what follows a backslash.
    fn escape(&mut self) -> char {
        let rest = &self.text[self.at..];
        let digits = rest.bytes().take(6).take_while(u8::is_ascii_hexdigit).count();
        if digits == 0 {
            let c = rest.chars().next().unwrap_or(char::REPLACEMENT_CHARACTER);
            self.at = (self.at + c.len_utf8()).min(self.text.len());
            return c;
        }
        self.at += digits;
        // One space after it belongs to it.
        self.at += usize::from(self.peek(0).is_some_and(is_space));
        let code = u32::from_str_radix(&rest[..digits], 16).unwrap_or(0);
        char::from_u32(code).filter(|c| *c != '\0').unwrap_or(char::REPLACEMENT_CHARACTER)
    }
}

#[cfg(test)]
mod tests {
    use super::{Found, read};

    fn found(text: &str) -> Vec<(usize, Found)> {
        let mut all = Vec::new();
        read(text, false, |line, found| all.push((line, found)));
        all
    }

    #[test]
    fn everything_that_is_loaded() {
        for (text, url, sheet) in [
            ("a { background: url( x.png ) }", "x.png", false),
            ("a { background: URL('x)y.png') }", "x)y.png", false),
            (r"a { background: u\72l(x.png) }", "x.png", false),
            (r"a { background: \000075 rl(x.png) }", "x.png", false),
            (r"a { background: url(\68ttp://x) }", "http://x", false),
            ("a { background: image-set('x.png' 1x) }", "x.png", false),
            ("a { background: image-set('x.png' type('image/png') calc(1x * 2)) }", "x.png", false),
            ("a { background: -webkit-image-set(url(x.png) 1x) }", "x.png", false),
            ("@import 'x.css' screen;", "x.css", true),
            ("@import url(x.css);", "x.css", true),
            ("@import url('x.css') supports(content: 'x');", "x.css", true),
            (r"@\69mport 'x.css';", "x.css", true),
            ("@import/**/\"x.css\"; a { content: 'http://no' }", "x.css", true),
            ("a { background: url(x.png", "x.png", false),
            // What ends a string, a number, a name.
            ("a { content: 'b\n; background: url(x.png); c: ' }", "x.png", false),
            ("a { content: 'b\\\nc'; background: url(x.png) }", "x.png", false),
            ("a { b: 1.url(x.png) }", "x.png", false),
            ("a { b: +url(x.png) }", "x.png", false),
            ("a { b: #url(#')'); c: url(x.png); d: '' }", "x.png", false),
        ] {
            assert_eq!(
                found(text),
                [(text[..text.find('x').unwrap()].matches('\n').count() + 1, Found::Address(url.into(), sheet))],
                "{text}"
            );
        }
        for nothing in [
            "a { content: 'url(http://x)' }",
            "/* url(http://x) */",
            "@charset 'UTF-8';",
            "@namespace epub 'http://www.idpf.org/2007/ops';",
            "@namespace url(http://www.w3.org/1999/xhtml);",
            "a[href^='http://'] { color: var(--x) }",
            "a { b: 1url(#); c: 1e3url(#) }",
            "@font-face { src: local('A') }",
            "\\",
            "@",
            "'",
            "'\\",
            "/*",
            "#",
            "-",
            "1e",
        ] {
            assert_eq!(found(nothing), [], "{nothing}");
        }
    }

    #[test]
    fn what_cannot_be_checked() {
        for text in ["image-set(var(--x) 1x)", "src(attr(x))", "url(a b)", "url(a'b)", "image-set((env(x)))"] {
            assert!(matches!(found(text)[..], [(1, Found::Unclear(_))]), "{text}");
        }
        assert_eq!(found("@charset 'x';"), [(1, Found::Encoding("x".into()))]);
    }

    #[test]
    fn lines_are_those_of_the_file() {
        assert_eq!(found("a\r\n{\r\n b: url(x) }"), [(3, Found::Address("x".into(), false))]);
    }
}
