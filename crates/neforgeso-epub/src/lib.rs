// SPDX-License-Identifier: AGPL-3.0-or-later
//! The strict profile for books in EPUB (`docs/epub.md`): [`check`] reads a book and names every place that breaks one of
//! its seven rules. It changes nothing and loads nothing. [`Book`] opens one for reading, if it breaks none.
//!
//! It helps whoever takes a book into a catalogue, and whoever shows one. A program that shows books must not rely on it
//! alone: it has to keep scripts and the network shut as well.

mod archive;
mod book;
mod content;
mod css;
mod package;
mod xml;

use std::{collections::BTreeMap, fmt};

pub use book::{Book, Place, way_out};

/// The largest book that is read, in bytes.
pub const MAX_BOOK: usize = 256 << 20;
/// The most its files may be together, unpacked.
pub const MAX_UNPACKED: u64 = 1 << 30;
/// The most files in it.
pub const MAX_FILES: usize = 20_000;
/// The most places that are named; the rest is only counted.
const MAX_FINDINGS: usize = 1000;
/// The longest a file name or a text in a finding gets, in characters: both may come from the book.
const MAX_SAID: usize = 1024;

/// The rules, numbered as in `docs/epub.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Rule {
    Archive = 1,
    Package = 2,
    Files = 3,
    Order = 4,
    Passive = 5,
    Local = 6,
    Xml = 7,
}

/// One place in a book, and what is to be said about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule: Rule,
    /// The file in the book; empty for the book as a whole.
    pub file: String,
    pub line: Option<usize>,
    pub what: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.file.is_empty() {
            f.write_str(&self.file)?;
            if let Some(line) = self.line {
                write!(f, ", line {line}")?;
            }
            f.write_str(": ")?;
        }
        write!(f, "{} (rule {})", self.what, self.rule as u8)
    }
}

/// What [`check`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// What breaks a rule. Empty: the book keeps the profile.
    pub refused: Vec<Finding>,
    /// How many more places break one, beyond those named.
    pub more: usize,
    /// What could be better, but breaks no rule.
    pub hints: Vec<Finding>,
}

impl Report {
    fn refuse(&mut self, rule: Rule, file: &str, line: Option<usize>, what: impl AsRef<str>) {
        if self.refused.len() < MAX_FINDINGS {
            self.refused.push(Finding { rule, file: said(file), line, what: said(what.as_ref()) });
        } else {
            self.more += 1;
        }
    }

    fn hint(&mut self, rule: Rule, file: &str, line: Option<usize>, what: impl AsRef<str>) {
        if self.hints.len() < MAX_FINDINGS {
            self.hints.push(Finding { rule, file: said(file), line, what: said(what.as_ref()) });
        }
    }

    /// How many places break a rule, named or not.
    fn count(&self) -> usize {
        self.refused.len() + self.more
    }
}

/// A text for people to read: control characters, which could change a terminal, are replaced, and it has an end.
fn said(text: &str) -> String {
    text.chars().take(MAX_SAID).map(|c| if c.is_control() { char::REPLACEMENT_CHARACTER } else { c }).collect()
}

/// The files of a book by their paths.
type Files = BTreeMap<String, Vec<u8>>;

/// Checks a book, given whole, against the profile.
pub fn check(book: &[u8]) -> Report {
    let mut report = Report::default();
    if let Some(files) = archive::read(book, &mut report)
        && let Some(package) = package::read(&files, &mut report)
    {
        content::check(&files, &package, &mut report);
    }
    report
}
