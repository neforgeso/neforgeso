// SPDX-License-Identifier: AGPL-3.0-or-later
//! The folder of the protocol (`docs/protocol.md`, 8.1): `neforgeso/v0/` on a disk, a stick or a web server. Nothing in
//! it is believed: what is read has its hash checked here, and its meaning in `neforgeso-core`.

use std::{
    fs,
    hash::{BuildHasher, Hasher, RandomState},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use kernoid_blob::{BlobError, Blobs, FolderBlobs};
use kernoid_core::{Sha256Hash, to_canonical_vec};
use kernoid_crypt::signed::Signed;
use neforgeso_core::{
    PART_MOST, SIGNED_MOST, Source,
    work::{File, Fingerprinter, MAX_MANIFEST, Manifest},
};

/// The largest file of a list that is read: `state` and `keys`.
const MAX_POINTER: u64 = 1 << 20;

/// How many branches of a list a folder names at most (protocol, 11).
const MAX_BRANCHES: usize = neforgeso_core::list::ENDS_MOST;

/// Why the folder could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("there is no library in {0}")]
    NoLibrary(PathBuf),
    #[error("{0}: {1}")]
    Io(PathBuf, io::Error),
    #[error(transparent)]
    Blob(#[from] BlobError),
    #[error("{0} cannot be read as the protocol says")]
    Form(PathBuf),
    #[error("{0} is a link to another place. In a library there are only ordinary folders, so nothing was done")]
    Link(PathBuf),
}

type Result<T, E = StoreError> = std::result::Result<T, E>;

/// How a work, or a file of it, is found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Condition {
    Whole,
    Damaged,
    Missing,
}

/// A library in a folder.
#[derive(Debug, Clone)]
pub struct Folder {
    root: PathBuf,
    bytes: FolderBlobs,
    signed: FolderBlobs,
}

impl Folder {
    /// The library in `place`, where it has to be already.
    pub fn open(place: &Path) -> Result<Self> {
        let root = place.join("neforgeso").join("v0");
        if !root.join("lists").is_dir() {
            return Err(StoreError::NoLibrary(place.to_owned()));
        }
        Self::at(root)
    }

    /// The library in `place`, made if it is not there. `place` itself has to be: a stick that is not plugged in must not
    /// become a folder on the disk.
    pub fn create(place: &Path) -> Result<Self> {
        if !place.is_dir() {
            return Err(StoreError::Io(place.to_owned(), io::ErrorKind::NotFound.into()));
        }
        let root = place.join("neforgeso").join("v0");
        no_links(&root)?;
        no_stubs(&root)?;
        let lists = root.join("lists");
        fs::create_dir_all(&lists).map_err(|e| StoreError::Io(lists, e))?;
        Self::at(root)
    }

    fn at(root: PathBuf) -> Result<Self> {
        no_links(&root)?;
        let (bytes, signed) = (FolderBlobs::open(&root.join("bytes"))?, FolderBlobs::open(&root.join("signed"))?);
        Ok(Folder { root, bytes, signed })
    }

    /// Whether both are the same folder.
    pub fn is(&self, other: &Folder) -> bool {
        match (self.root.canonicalize(), other.root.canonicalize()) {
            (Ok(one), Ok(two)) => one == two,
            _ => false,
        }
    }

    /// Removes what an interrupted copy left half written. Nobody else may write to the folder now.
    pub fn tidy(&self) -> Result<()> {
        self.bytes.remove_unfinished()?;
        self.signed.remove_unfinished()?;
        for name in ["bytes", "signed"] {
            remove_begun(&self.root.join(name).join("sha256"), &["incoming-"])?;
        }
        for list in self.lists()? {
            remove_begun(
                &self.root.join("lists").join(list.hex()),
                &["state.partial-", "keys.partial-", "branches.partial-"],
            )?;
        }
        Ok(())
    }

    /// The ids of the lists that are here.
    pub fn lists(&self) -> Result<Vec<Sha256Hash>> {
        let folder = self.root.join("lists");
        let error = |e| StoreError::Io(folder.clone(), e);
        let mut lists = Vec::new();
        for entry in fs::read_dir(&folder).map_err(error)? {
            let name = entry.map_err(error)?.file_name();
            lists.extend(name.to_str().and_then(|name| format!("sha256:{name}").parse::<Sha256Hash>().ok()));
        }
        lists.sort();
        Ok(lists)
    }

    fn list_file(&self, list: &Sha256Hash, name: &str) -> PathBuf {
        self.root.join("lists").join(list.hex()).join(name)
    }

    /// The id of the newest state; none if there is none, as after a copy that did not get to its end.
    pub fn state(&self, list: &Sha256Hash) -> Result<Option<Sha256Hash>> {
        read_json(&self.list_file(list, "state"))
    }

    /// The ids of the changes of key.
    pub fn keys(&self, list: &Sha256Hash) -> Result<Vec<Sha256Hash>> {
        Ok(read_json(&self.list_file(list, "keys"))?.unwrap_or_default())
    }

    /// Names the newest state. Everything it leads to has to be here before.
    pub fn set_state(&self, list: &Sha256Hash, state: Option<&Sha256Hash>) -> Result<()> {
        let path = self.list_file(list, "state");
        match state {
            Some(state) => write_file(&path, &to_canonical_vec(state).expect("an id has a canonical encoding")),
            None => match fs::remove_file(&path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(StoreError::Io(path, e)),
                _ => Ok(()),
            },
        }
    }

    pub fn set_keys(&self, list: &Sha256Hash, keys: &[Sha256Hash]) -> Result<()> {
        write_file(&self.list_file(list, "keys"), &to_canonical_vec(keys).expect("ids have a canonical encoding"))
    }

    /// The ends of branches that whoever wrote here knew of (protocol, 8.1). Only a hint: at most 100 are read, and one that
    /// cannot be read is none.
    pub fn branches(&self, list: &Sha256Hash) -> Vec<Sha256Hash> {
        let mut ends: Vec<Sha256Hash> = read_json(&self.list_file(list, "branches")).ok().flatten().unwrap_or_default();
        ends.truncate(MAX_BRANCHES);
        ends
    }

    /// Names the ends of the branches that are kept here beside the newest state.
    pub fn set_branches(&self, list: &Sha256Hash, ends: &[Sha256Hash]) -> Result<()> {
        let path = self.list_file(list, "branches");
        let ends = &ends[..ends.len().min(MAX_BRANCHES)];
        if ends.is_empty() && matches!(read_up_to(&path, MAX_POINTER), Ok(None)) {
            return Ok(());
        }
        write_file(&path, &to_canonical_vec(ends).expect("ids have a canonical encoding"))
    }

    /// Keeps a signed object under its id.
    pub fn put_signed(&self, signed: &Signed) -> Result<()> {
        // `FolderBlobs` names a file by the hash of its content, a signed object is named by its event's id.
        let hex = signed.id().hex();
        let path = self.root.join("signed").join("sha256").join(&hex[..2]).join(&hex);
        let json = signed.to_canonical();
        if read_up_to(&path, SIGNED_MOST as u64).is_ok_and(|there| there.as_deref() == Some(&json)) {
            Ok(())
        } else {
            write_file(&path, &json)
        }
    }

    pub fn put_bytes(&self, bytes: &[u8]) -> Result<Sha256Hash> {
        let hash = Sha256Hash::of(bytes);
        self.make_room(&hash)?;
        Ok(self.bytes.put(bytes)?)
    }

    /// Removes damaged bytes under this hash: kernoid-blob keeps a file of the right length and does not look into it.
    fn make_room(&self, hash: &Sha256Hash) -> Result<()> {
        if self.bytes.contains(hash)? && !matches!(self.intact(hash), Ok(true)) {
            self.bytes.remove(hash)?;
        }
        Ok(())
    }

    fn intact(&self, hash: &Sha256Hash) -> Result<bool> {
        let Some(mut reader) = self.bytes.open(hash)? else { return Ok(false) };
        match io::copy(&mut reader, &mut io::sink()) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => Ok(false),
            Err(e) => Err(BlobError::Io(e).into()),
        }
    }

    /// Takes a file from anywhere into the library and returns what a manifest says about it.
    pub fn take_file(&self, path: &Path) -> Result<(Sha256Hash, u64, Sha256Hash)> {
        let error = |e| StoreError::Io(path.to_owned(), e);
        let mut found = Fingerprinter::default();
        io::copy(&mut fs::File::open(path).map_err(error)?, &mut found).map_err(error)?;
        let found = found.finish();
        self.make_room(&found.sha256)?;
        // Read a second time and compared: the file may be changing under our hands.
        let mut again = fs::File::open(path).map_err(error)?;
        self.bytes.put_verified(&found.sha256, found.size, &mut again)?;
        Ok((found.sha256, found.size, found.tree))
    }

    /// The manifest of a work with its bytes, checked.
    pub fn manifest(&self, work: &Sha256Hash) -> Result<(Manifest, Vec<u8>), Condition> {
        match self.small(work, MAX_MANIFEST) {
            Ok(None) => Err(Condition::Missing),
            Ok(Some(bytes)) => Manifest::read(&bytes).map(|m| (m, bytes)).map_err(|_| Condition::Damaged),
            Err(_) => Err(Condition::Damaged),
        }
    }

    /// Reads a file of a work completely and compares size, hash and tree.
    pub fn check_file(&self, file: &File) -> Condition {
        // Only an ordinary file is opened: a pipe would keep the program waiting for ever.
        let Ok(true) = self.bytes.contains(&file.sha256) else { return Condition::Missing };
        let Ok(Some(size)) = self.bytes.size(&file.sha256) else { return Condition::Missing };
        if size != file.size {
            return Condition::Damaged;
        }
        let mut found = Fingerprinter::default();
        match self.bytes.open(&file.sha256) {
            Ok(Some(mut reader)) => {
                if io::copy(&mut reader, &mut found).is_err() {
                    return Condition::Damaged;
                }
            }
            Ok(None) => return Condition::Missing,
            Err(_) => return Condition::Damaged,
        }
        let found = found.finish();
        let whole = (found.size, found.sha256, found.tree) == (file.size, file.sha256, file.tree);
        if whole { Condition::Whole } else { Condition::Damaged }
    }

    /// Copies a file of a work from `from`, if it is whole there, over what may be here. Says how it was there.
    pub fn copy_file(&self, from: &Folder, file: &File) -> Result<Condition> {
        // Checked before anything here is touched.
        let there = from.check_file(file);
        if there == Condition::Whole {
            self.make_room(&file.sha256)?;
            let mut reader = from.bytes.open(&file.sha256)?.ok_or(BlobError::NotFound)?;
            self.bytes.put_verified(&file.sha256, file.size, &mut reader)?;
        }
        Ok(there)
    }

    /// How many bytes lie under a hash, whether they are the right ones or not.
    pub fn size(&self, hash: &Sha256Hash) -> Result<Option<u64>> {
        Ok(self.bytes.size(hash)?)
    }

    /// The bytes under a hash. Reading them fails at the end with `InvalidData` if they are damaged.
    pub fn open_file(&self, hash: &Sha256Hash) -> Result<Option<Box<dyn io::Read + Send>>> {
        // `contains` is false for what is no ordinary file.
        if !self.bytes.contains(hash)? {
            return Ok(None);
        }
        Ok(self.bytes.open(hash)?)
    }

    /// Bytes that are held in memory, if they are not larger than `most`.
    pub fn small(&self, hash: &Sha256Hash, most: u64) -> Result<Option<Vec<u8>>> {
        // `contains` is false for what is no ordinary file.
        if !self.bytes.contains(hash)? {
            return Ok(None);
        }
        if self.bytes.size(hash)?.is_some_and(|size| size > most) {
            return Err(BlobError::TooLarge(most).into());
        }
        Ok(self.bytes.get(hash)?)
    }
}

impl Source for Folder {
    fn signed(&self, id: &Sha256Hash) -> Result<Option<Vec<u8>>, String> {
        let hex = id.hex();
        read_up_to(&self.root.join("signed").join("sha256").join(&hex[..2]).join(&hex), SIGNED_MOST as u64)
            .map_err(|e| e.to_string())
    }

    fn bytes(&self, hash: &Sha256Hash) -> Result<Option<Vec<u8>>, String> {
        self.small(hash, PART_MOST as u64).map_err(|e| e.to_string())
    }
}

/// Refuses a library in which a folder is a link: whoever writes there would write somewhere else.
fn no_links(root: &Path) -> Result<()> {
    let check = |path: PathBuf| match fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_symlink() => Err(StoreError::Link(path)),
        Err(e) if !matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => {
            Err(StoreError::Io(path, e))
        }
        _ => Ok(()),
    };
    check(root.parent().expect("`neforgeso`").to_owned())?;
    check(root.to_owned())?;
    for name in ["lists", "bytes", "signed", "bytes/sha256", "signed/sha256"] {
        let folder = root.join(name);
        check(folder.clone())?;
        if folder.is_dir() {
            for entry in fs::read_dir(&folder).map_err(|e| StoreError::Io(folder.clone(), e))? {
                check(entry.map_err(|e| StoreError::Io(folder.clone(), e))?.path())?;
            }
        }
    }
    Ok(())
}

/// Removes empty files where a folder belongs. A stick with FAT that is pulled out while a folder is made may hold its name
/// without the mark that it is one; nothing could be written there again. Only for whoever writes to the library.
fn no_stubs(root: &Path) -> Result<()> {
    let stub = |path: &Path| fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() == 0);
    let remove = |path: PathBuf| fs::remove_file(&path).map_err(|e| StoreError::Io(path, e));
    for (name, digits) in [("lists", 64), ("bytes", 0), ("signed", 0), ("bytes/sha256", 2), ("signed/sha256", 2)] {
        let folder = root.join(name);
        if stub(&folder) {
            remove(folder)?;
        } else if digits > 0 && folder.is_dir() {
            for entry in fs::read_dir(&folder).map_err(|e| StoreError::Io(folder.clone(), e))? {
                let entry = entry.map_err(|e| StoreError::Io(folder.clone(), e))?;
                let name = entry.file_name();
                let ours = name.len() == digits && name.to_string_lossy().bytes().all(|c| c.is_ascii_hexdigit());
                if ours && stub(&entry.path()) {
                    remove(entry.path())?;
                }
            }
        }
    }
    Ok(())
}

/// Removes the files in a folder whose names begin so. On a stick, macOS keeps what it notes about a file in a second one,
/// with `._` before the name, and when a copy breaks off, that one can stay behind alone.
fn remove_begun(folder: &Path, begins: &[&str]) -> Result<()> {
    let error = |e| StoreError::Io(folder.to_owned(), e);
    for file in fs::read_dir(folder).map_err(error)? {
        let file = file.map_err(error)?;
        let name = file.file_name();
        let name = name.to_string_lossy();
        let name = name.strip_prefix("._").unwrap_or(&name);
        if begins.iter().any(|begin| name.starts_with(begin)) && file.file_type().map_err(error)?.is_file() {
            match fs::remove_file(file.path()) {
                // The second file goes with the first.
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(error(e)),
                _ => {}
            }
        }
    }
    Ok(())
}

/// The content of an ordinary file; none if there is none.
pub fn read_up_to(path: &Path, most: u64) -> Result<Option<Vec<u8>>> {
    let error = |e| StoreError::Io(path.to_owned(), e);
    match fs::metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(error(e)),
        Ok(meta) if !meta.is_file() || meta.len() > most => return Err(StoreError::Form(path.to_owned())),
        Ok(_) => {}
    }
    let mut bytes = Vec::new();
    fs::File::open(path).and_then(|file| file.take(most + 1).read_to_end(&mut bytes)).map_err(error)?;
    if bytes.len() as u64 > most { Err(StoreError::Form(path.to_owned())) } else { Ok(Some(bytes)) }
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let Some(bytes) = read_up_to(path, MAX_POINTER)? else { return Ok(None) };
    serde_json::from_slice(&bytes).map(Some).map_err(|_| StoreError::Form(path.to_owned()))
}

/// Writes a file beside its place and moves it there, so that the old or the new one is there, never half of one.
pub fn write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let folder = path.parent().expect("a file in a folder");
    // The name kernoid-blob gives such files, so that `tidy` finds them, too. Nobody can know it beforehand, and what is
    // already there is not opened: on a stick it could be a link to somebody's file.
    let mut name = path.file_name().expect("a file").to_owned();
    name.push(format!(".partial-{:016x}", RandomState::new().build_hasher().finish()));
    let partial = folder.join(name);
    let write = || {
        fs::create_dir_all(folder)?;
        let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&partial)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&partial, path)?;
        // So that the new name outlives a power cut. Some file systems cannot do it; then it is as good as it gets.
        #[cfg(unix)]
        let _ = fs::File::open(folder).and_then(|folder| folder.sync_all());
        Ok(())
    };
    write().map_err(|e: io::Error| {
        if e.kind() != io::ErrorKind::AlreadyExists {
            let _ = fs::remove_file(&partial);
        }
        StoreError::Io(path.to_owned(), e)
    })
}
