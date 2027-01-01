// SPDX-License-Identifier: AGPL-3.0-or-later
//! Libraries, sticks and books for the tests. Not every test file needs all of it.
#![allow(dead_code)]

use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
};

use kernoid_codec::zip::ZipWriter;
use neforgeso_service::{Added, Details, Library, Report, Secrets, Work};

/// A folder of its own, removed at the end.
pub struct Place(pub PathBuf);

impl Place {
    pub fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!("neforgeso-test-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let place = std::env::temp_dir().join(name);
        fs::create_dir(&place).unwrap();
        Place(place)
    }

    pub fn dir(&self, name: &str) -> PathBuf {
        let dir = self.0.join(name);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    pub fn library(&self, name: &str) -> Library {
        Library::open(&self.0.join(name), Secrets::Folder(self.0.join(format!("{name}-keys")))).unwrap()
    }

    pub fn file(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.dir("files").join(name);
        fs::write(&path, content).unwrap();
        path
    }

    pub fn add(&self, library: &Library, name: &str) -> Work {
        let file = self.file(&format!("{name}.txt"), format!("The text of {name}. ").repeat(30_000).as_bytes());
        taken(library.add(&[file], &details(name)).unwrap())
    }

    /// A library with a published catalogue of these works, and its recovery code.
    pub fn kept(&self, name: &str, works: &[&str]) -> (Library, String) {
        let library = self.library(name);
        let new = library.init("Test").unwrap();
        let code = new.code.to_string();
        library.commit(new).unwrap();
        works.iter().for_each(|work| drop(self.add(&library, work)));
        library.publish().unwrap();
        (library, code)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn taken(added: Added) -> Work {
    match added {
        Added::Taken(work, _) => work,
        Added::Refused(books) => panic!("{books:?}"),
    }
}

/// A small book in EPUB with this in its only chapter.
pub fn epub(body: &str) -> Vec<u8> {
    let container = r#"<container xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles><rootfile full-path="book.opf"/></rootfiles></container>"#;
    let package = r#"<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="i"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="i">x</dc:identifier><dc:title>x</dc:title><dc:language>de</dc:language><meta property="dcterms:modified">2026-01-01T00:00:00Z</meta></metadata><manifest><item id="a" href="a.xhtml" media-type="application/xhtml+xml" properties="nav"/></manifest><spine><itemref idref="a"/></spine></package>"#;
    let chapter = format!(
        r#"<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops"><body><nav epub:type="toc"><ol><li><a href="a.xhtml">x</a></li></ol></nav>{body}</body></html>"#
    );
    let mut zip = ZipWriter::new(Vec::new(), "2026-01-01T00:00:00Z".parse().unwrap());
    zip.add("mimetype", b"application/epub+zip").unwrap();
    zip.add("META-INF/container.xml", container.as_bytes()).unwrap();
    zip.add("book.opf", package.as_bytes()).unwrap();
    zip.add("a.xhtml", chapter.as_bytes()).unwrap();
    zip.finish().unwrap()
}

pub fn details(title: &str) -> Details {
    Details {
        title: title.into(),
        kind: "text".into(),
        rights: "public-domain".into(),
        place: "*".into(),
        ..Details::default()
    }
}

pub fn copy_all(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_all(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// All files below a folder whose size is more than `least`.
pub fn files(folder: &Path, least: u64) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files(&path, least));
        } else if path.metadata().unwrap().len() > least {
            found.push(path);
        }
    }
    found
}

pub fn flip(path: &Path) {
    let mut bytes = fs::read(path).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    fs::write(path, bytes).unwrap();
}

pub fn only(mut reports: Vec<Report>) -> Report {
    assert_eq!(reports.len(), 1);
    reports.remove(0)
}

/// Takes the one catalogue of a copy that is new to the library.
pub fn follow_new(library: &Library, stick: &Path) -> Report {
    let (reports, unknown) = library.follow(stick, None).unwrap();
    assert!(reports.is_empty(), "nothing is taken in unasked");
    only(library.follow(stick, Some(unknown[0].0)).unwrap().0)
}

pub fn follow(library: &Library, stick: &Path) -> Report {
    only(library.follow(stick, None).unwrap().0)
}
