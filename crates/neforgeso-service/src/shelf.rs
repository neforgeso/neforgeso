// SPDX-License-Identifier: AGPL-3.0-or-later
//! Reading: the catalogues, the works and what is in their books. Nothing is written, so it needs no lock, and `nefo` can
//! work in the library meanwhile: files there are named by their content, and those that change are replaced whole.

use std::{
    fmt, io,
    path::Path,
    sync::{Arc, Mutex, PoisonError},
};

use kernoid_blob::BlobError;
use kernoid_core::Sha256Hash;
use kernoid_runtime::error::Result;
use neforgeso_core::work::File;
use neforgeso_epub::Book;
use neforgeso_store::{Condition, Folder, StoreError};

use crate::{EPUB, Library, Listed, Secrets};

/// The most books that stay unpacked in memory, and the most bytes they take together; the newest always stays.
const OPEN_BOOKS: usize = 3;
const OPEN_BYTES: usize = 512 << 20;

/// Where links out of a book lead: a page of the reader's own that says where to, before anybody is asked there. The
/// address follows, percent-encoded; behind `#` it is sent to no server.
pub const EXIT: &str = "/leave#";

/// Why something cannot be read.
#[derive(Debug)]
pub enum Unreadable {
    /// It is not in the library.
    Missing,
    /// What is there has another hash than it should.
    Damaged,
    /// A file that is no book, or a book that is broken or breaks the profile; why.
    Broken(String),
    Failed(StoreError),
}

impl fmt::Display for Unreadable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unreadable::Missing => f.write_str("this is not in the library"),
            Unreadable::Damaged => {
                f.write_str("this is damaged. `nefo follow` with a good copy, such as a stick, replaces it")
            }
            Unreadable::Broken(why) => f.write_str(why),
            Unreadable::Failed(why) => why.fmt(f),
        }
    }
}

impl std::error::Error for Unreadable {}

impl From<StoreError> for Unreadable {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Blob(BlobError::Io(e)) if e.kind() == io::ErrorKind::InvalidData => Unreadable::Damaged,
            StoreError::Blob(BlobError::Damaged(_) | BlobError::Mismatch { .. } | BlobError::TooLarge(_)) => {
                Unreadable::Damaged
            }
            error => Unreadable::Failed(error),
        }
    }
}

/// A library that is only read.
#[derive(Debug)]
pub struct Shelf {
    library: Library,
    /// The books read last, the newest at the end.
    open: Mutex<Vec<(Sha256Hash, Arc<Book>)>>,
}

impl Shelf {
    /// The library in `home`, where it has to be already.
    pub fn open(home: &Path) -> Result<Self> {
        let folder = Folder::open(home)?;
        // Without a lock nothing is written, and no key is asked for.
        let library = Library { home: home.to_owned(), folder, secrets: Secrets::System, _lock: None };
        Ok(Shelf { library, open: Mutex::default() })
    }

    /// The catalogues, checked as before every use.
    pub fn list(&self) -> Result<Vec<Listed>> {
        Ok(self.library.list()?.0)
    }

    /// The files of a work.
    pub fn files(&self, work: &Sha256Hash) -> Result<Vec<File>, Unreadable> {
        match self.library.folder.manifest(work) {
            Ok((manifest, _)) => Ok(manifest.files),
            Err(Condition::Missing) => Err(Unreadable::Missing),
            Err(_) => Err(Unreadable::Damaged),
        }
    }

    fn file(&self, work: &Sha256Hash, number: usize) -> Result<File, Unreadable> {
        self.files(work)?.into_iter().nth(number).ok_or(Unreadable::Missing)
    }

    /// A file of a work, counted from 0, and its bytes: as many as its size says. Reading them fails at the end if they are damaged.
    pub fn read(&self, work: &Sha256Hash, number: usize) -> Result<(File, Box<dyn io::Read + Send>), Unreadable> {
        let file = self.file(work, number)?;
        let bytes = self.library.folder.open_file(&file.sha256)?.ok_or(Unreadable::Missing)?;
        if self.library.folder.size(&file.sha256)? != Some(file.size) {
            return Err(Unreadable::Damaged);
        }
        Ok((file, bytes))
    }

    /// A file of a work as a book. Its bytes are checked before anything in them is looked at.
    pub fn book(&self, work: &Sha256Hash, number: usize) -> Result<Arc<Book>, Unreadable> {
        let file = self.file(work, number)?;
        if file.media != EPUB {
            return Err(Unreadable::Broken("this is no book in EPUB".into()));
        }
        // Held until the book is open: a page asks for its pictures all at once.
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(at) = open.iter().position(|(id, _)| *id == file.sha256) {
            let found = open.remove(at);
            open.push(found);
        } else {
            let most = neforgeso_epub::MAX_BOOK as u64;
            if file.size > most {
                let why = format!("the book is larger than {} MiB and is not shown", most >> 20);
                return Err(Unreadable::Broken(why));
            }
            let bytes = self.library.folder.small(&file.sha256, file.size)?.ok_or(Unreadable::Missing)?;
            let book = Book::open(&bytes, EXIT).map_err(|report| {
                let why = report.refused.first().map(|one| format!(": {one}")).unwrap_or_default();
                Unreadable::Broken(format!("this book breaks the rules for books and is not shown{why}"))
            })?;
            open.push((file.sha256, Arc::new(book)));
            let mut bytes = open.iter().map(|(_, book)| book.size()).sum::<usize>();
            while open.len() > 1 && (open.len() > OPEN_BOOKS || bytes > OPEN_BYTES) {
                bytes -= open.remove(0).1.size();
            }
        }
        Ok(open.last().expect("just added").1.clone())
    }
}
