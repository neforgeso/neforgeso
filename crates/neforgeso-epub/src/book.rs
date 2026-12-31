// SPDX-License-Identifier: AGPL-3.0-or-later
//! A book opened for reading: its chapters in their order, its table of contents, its files with their types.

use std::collections::BTreeMap;

use kernoid_markup::xml::{Event, Tag};

use crate::{
    Files, Report, archive,
    content::{self, names_contents, resolve},
    package, xml,
};

/// The most entries of a table of contents that are read, and the longest an entry gets, in characters.
const MAX_ENTRIES: usize = 20_000;
const MAX_TITLE: usize = 500;

/// An entry of the table of contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub title: String,
    /// The file in the book, and the place in it; none for a mere heading.
    pub file: Option<String>,
    pub fragment: Option<String>,
    /// How deep it lies below others, from 0.
    pub depth: usize,
}

/// A book for reading. It keeps the profile; still, whoever shows it keeps scripts and the network shut as well.
#[derive(Debug, Clone)]
pub struct Book {
    files: Files,
    media: BTreeMap<String, String>,
    order: Vec<String>,
    contents: Vec<Place>,
}

impl Book {
    /// Opens a book, given whole.
    ///
    /// # Errors
    ///
    /// What [`crate::check`] says, if the book breaks the profile: no policy keeps a browser from everything that the rules
    /// refuse, and whoever kept the catalogue may not have checked it.
    pub fn open(book: &[u8]) -> Result<Self, Report> {
        let mut report = Report::default();
        let Some(files) = archive::read(book, &mut report) else { return Err(report) };
        let Some(package) = package::read(&files, &mut report) else { return Err(report) };
        content::check(&files, &package, &mut report);
        if report.count() > 0 || package.order.is_empty() {
            return Err(report);
        }
        let contents = package.nav.as_deref().map_or_else(Vec::new, |nav| contents(nav, &files[nav]));
        Ok(Book { files, media: package.media, order: package.order, contents })
    }

    /// The files of the chapters, in the order of reading.
    pub fn order(&self) -> &[String] {
        &self.order
    }

    /// The table of contents; empty if the book has none that can be read.
    pub fn contents(&self) -> &[Place] {
        &self.contents
    }

    /// A file of the book with its media type: only those the package lists, of a type the profile knows.
    pub fn file(&self, path: &str) -> Option<(&str, &[u8])> {
        Some((self.media.get(path)?, self.files.get(path)?))
    }

    /// The bytes all files take together.
    pub fn size(&self) -> usize {
        self.files.values().map(Vec::len).sum()
    }
}

/// Reads the table of contents: `<nav epub:type="toc">` with lists in lists (EPUB 3.3, 5.4.1). What is broken ends it.
fn contents(nav: &str, bytes: &[u8]) -> Vec<Place> {
    let mut places = Vec::<Place>::new();
    // How many elements are open, and how many are around the table; how many lists are open in it.
    let (mut open, mut around, mut lists) = (0_usize, None, 0_usize);
    // Only the first table counts: any later one has its own purpose.
    let mut done = false;
    // The entry that is being read, and how many elements are open around it.
    let mut entry: Option<(usize, Place)> = None;
    xml::read(nav, bytes, true, &mut Report::default(), |_, event, _| match event {
        Event::Start(tag) => {
            match tag.local {
                "nav" if around.is_none() && !done && names_contents(tag) => around = Some(open),
                "ol" if around.is_some() => lists += 1,
                // A heading above the lists may hold a `<span>`, too.
                "a" | "span" if around.is_some() && entry.is_none() && (tag.local == "a" || lists > 0) => {
                    entry = Some((open, place(nav, tag, lists.saturating_sub(1))));
                }
                _ => {}
            }
            open += 1;
        }
        Event::Text(text) => {
            if let Some((_, place)) = &mut entry {
                place.title.push_str(&text.text);
            }
        }
        Event::End(end) => {
            open = open.saturating_sub(1);
            if let Some((_, mut place)) = entry.take_if(|(depth, _)| *depth == open) {
                place.title = place.title.split_whitespace().collect::<Vec<_>>().join(" ");
                place.title = place.title.chars().take(MAX_TITLE).collect();
                if !place.title.is_empty() && places.len() < MAX_ENTRIES {
                    places.push(place);
                }
            }
            if around == Some(open) {
                (around, done) = (None, true);
            } else if around.is_some() && end.local == "ol" {
                lists = lists.saturating_sub(1);
            }
        }
        _ => {}
    });
    places
}

fn place(nav: &str, tag: &Tag, depth: usize) -> Place {
    let href = tag.attribute("href").filter(|_| tag.local == "a");
    let file = href.and_then(|href| resolve(nav, href));
    let fragment = href.and_then(|href| Some(href.split_once('#')?.1.to_owned()));
    Place { title: String::new(), fragment: fragment.filter(|_| file.is_some()), file, depth }
}

#[cfg(test)]
mod tests {
    use super::contents;

    #[test]
    fn the_table_of_contents() {
        let nav = r##"<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops"><body>
            <nav epub:type="landmarks"><ol><li><a href="no.xhtml">No</a></li></ol></nav>
            <nav epub:type="toc"><h1>Contents</h1><ol>
              <li><a href="one.xhtml#a%20b">The <i>first</i>
                 chapter</a><ol><li><a href="../x/two.xhtml">Below</a></li></ol></li>
              <li><span>Only a heading</span><ol><li><a href="https://example.org/">Away</a></li></ol></li>
            </ol></nav>
            <nav epub:type="toc"><ol><li><a href="no.xhtml">No</a></li></ol></nav></body></html>"##;
        let found = contents("a/nav.xhtml", nav.as_bytes());
        let found: Vec<_> = found
            .iter()
            .map(|one| (one.title.as_str(), one.file.as_deref(), one.fragment.as_deref(), one.depth))
            .collect();
        assert_eq!(
            found,
            [
                ("The first chapter", Some("a/one.xhtml"), Some("a%20b"), 0),
                ("Below", Some("x/two.xhtml"), None, 1),
                ("Only a heading", None, None, 0),
                ("Away", None, None, 1),
            ]
        );
        assert_eq!(contents("nav.xhtml", b"<nav"), []);
    }
}
