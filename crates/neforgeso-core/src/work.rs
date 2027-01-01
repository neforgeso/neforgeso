// SPDX-License-Identifier: AGPL-3.0-or-later
//! Works (protocol, 3): a manifest that names files by their hashes, and the hashes of a file.

use std::{collections::BTreeSet, io};

use kernoid_core::{Hasher, Object, Sha256Hash, canonicalize, from_root, to_root};
use serde::{Deserialize, Serialize};

/// The size of the chunks a file's Merkle tree is built over.
pub const CHUNK: usize = 256 * 1024;

/// The largest manifest that is read (protocol, 11).
pub const MAX_MANIFEST: u64 = 4 << 20;
/// The most files a work has (protocol, 11).
pub const MAX_FILES: usize = 10_000;

/// Why a manifest is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WorkError {
    #[error("not a manifest: {0}")]
    Form(String),
    #[error("the manifest is not in canonical form")]
    NotCanonical,
    #[error("the manifest is of version {0}, which this program does not know")]
    Version(u64),
    #[error("the manifest names no file")]
    Empty,
    #[error("the manifest names more than {MAX_FILES} files or is larger than 4 MiB")]
    TooLarge,
    #[error("the path {0:?} {1}")]
    Path(String, &'static str),
}

/// What a work consists of. Its name is the hash of the manifest's bytes ([`Manifest::to_bytes`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub v: u64,
    pub files: Vec<File>,
    /// The work this one corrects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<Sha256Hash>,
}

/// A file of a work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct File {
    pub path: String,
    pub media: String,
    #[serde(deserialize_with = "kernoid_core::safe_u64")]
    pub size: u64,
    pub sha256: Sha256Hash,
    /// The root of the Merkle tree (RFC 9162) over the file's chunks.
    pub tree: Sha256Hash,
}

impl Object for Manifest {
    const TYPE: &'static str = "neforgeso_work";
}

impl Manifest {
    /// The canonical bytes, whose hash names the work.
    pub fn to_bytes(&self) -> Result<Vec<u8>, WorkError> {
        self.check()?;
        let bytes = to_root(self).map_err(|e| WorkError::Form(e.to_string()))?;
        if bytes.len() as u64 > MAX_MANIFEST { Err(WorkError::TooLarge) } else { Ok(bytes) }
    }

    /// Reads and checks a manifest. The caller has compared the bytes with the name of the work.
    pub fn read(bytes: &[u8]) -> Result<Self, WorkError> {
        if bytes.len() as u64 > MAX_MANIFEST {
            return Err(WorkError::TooLarge);
        }
        let form = |e: String| WorkError::Form(e);
        if canonicalize(bytes).map_err(|e| form(e.to_string()))? != bytes {
            return Err(WorkError::NotCanonical);
        }
        if !crate::list::whole_numbers_in(bytes) {
            return Err(form("a number is below 0".into()));
        }
        let manifest: Manifest = from_root(bytes).map_err(|e| form(e.to_string()))?;
        manifest.check()?;
        Ok(manifest)
    }

    fn check(&self) -> Result<(), WorkError> {
        if self.v != crate::VERSION {
            return Err(WorkError::Version(self.v));
        }
        if self.files.is_empty() {
            return Err(WorkError::Empty);
        }
        if self.files.len() > MAX_FILES {
            return Err(WorkError::TooLarge);
        }
        let mut seen = BTreeSet::new();
        for file in &self.files {
            let refuse = |why| Err(WorkError::Path(file.path.clone(), why));
            if let Err(why) = check_path(&file.path) {
                return refuse(why);
            }
            if !seen.insert(file.path.to_lowercase()) {
                return refuse("is there twice, if upper and lower case are the same");
            }
        }
        // A file cannot also be the folder of another.
        for file in &self.files {
            let mut folder = file.path.to_lowercase();
            while let Some(at) = folder.rfind('/') {
                folder.truncate(at);
                if seen.contains(&folder) {
                    return Err(WorkError::Path(file.path.clone(), "lies in a folder that is also a file"));
                }
            }
        }
        Ok(())
    }

    /// The bytes of the manifest and all files together, as a catalogue names them; none beyond what a number can hold.
    pub fn total(&self, manifest_bytes: usize) -> Option<u64> {
        self.files.iter().try_fold(manifest_bytes as u64, |sum, file| sum.checked_add(file.size))
    }
}

/// Whether a path is one the protocol allows (3.2).
pub fn check_path(path: &str) -> Result<(), &'static str> {
    if path.starts_with('/') {
        return Err("is not relative");
    }
    if path.split('/').any(str::is_empty) {
        return Err("has an empty part");
    }
    if path.split('/').any(|part| part == "." || part == "..") {
        return Err("has `.` or `..` as a part");
    }
    if path.contains('\\') || path.chars().any(char::is_control) {
        return Err("contains a backslash or a control character");
    }
    if kernoid_codec::idna::nfc(path) != path {
        return Err("is not in Unicode's form NFC");
    }
    Ok(())
}

/// Size, hash and tree of a file's bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fingerprint {
    pub size: u64,
    pub sha256: Sha256Hash,
    pub tree: Sha256Hash,
}

/// Takes a file's bytes one after another, however long it is.
#[derive(Debug, Default)]
pub struct Fingerprinter {
    size: u64,
    whole: Hasher,
    leaves: Vec<Sha256Hash>,
    leaf: Option<Hasher>,
    filled: usize,
}

impl Fingerprinter {
    pub fn update(&mut self, mut bytes: &[u8]) {
        self.size += bytes.len() as u64;
        self.whole.update(bytes);
        while !bytes.is_empty() {
            let leaf = self.leaf.get_or_insert_with(|| labelled(0));
            let (now, later) = bytes.split_at(bytes.len().min(CHUNK - self.filled));
            leaf.update(now);
            self.filled += now.len();
            if self.filled == CHUNK {
                self.leaves.extend(self.leaf.take().map(Hasher::finish));
                self.filled = 0;
            }
            bytes = later;
        }
    }

    pub fn finish(mut self) -> Fingerprint {
        self.leaves.extend(self.leaf.take().map(Hasher::finish));
        Fingerprint { size: self.size, sha256: self.whole.finish(), tree: root(&self.leaves) }
    }
}

impl io::Write for Fingerprinter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// RFC 9162, 2.1.1: a leaf's hash begins with 0, a node's with 1.
fn labelled(label: u8) -> Hasher {
    let mut hasher = Hasher::default();
    hasher.update(&[label]);
    hasher
}

fn root(leaves: &[Sha256Hash]) -> Sha256Hash {
    match leaves {
        [] => Sha256Hash::of(b""),
        [one] => *one,
        many => {
            let left = many.len().next_power_of_two() / 2;
            let mut node = labelled(1);
            node.update(&root(&many[..left]).0);
            node.update(&root(&many[left..]).0);
            node.finish()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str) -> File {
        let hash = Sha256Hash::of(b"");
        File { path: path.into(), media: "text/plain".into(), size: 0, sha256: hash, tree: hash }
    }

    fn work(paths: &[&str]) -> Manifest {
        Manifest { v: 0, files: paths.iter().map(|p| file(p)).collect(), previous: None }
    }

    /// kernoid's tree wants all chunks in memory; both must give the same root.
    #[test]
    fn the_tree_is_that_of_rfc_9162() {
        for size in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 5 * CHUNK + 7, 8 * CHUNK] {
            let bytes: Vec<u8> = (0..size).map(|i| (i * 31 / 7) as u8).collect();
            let mut fingerprinter = Fingerprinter::default();
            for part in bytes.chunks(100_003) {
                fingerprinter.update(part);
            }
            let found = fingerprinter.finish();
            assert_eq!(found.tree, kernoid_core::log::checkpoint::merkle_root(bytes.chunks(CHUNK)), "{size}");
            assert_eq!((found.size, found.sha256), (size as u64, Sha256Hash::of(&bytes)));
        }
    }

    #[test]
    fn paths() {
        for good in ["faust.epub", "a/b/c.txt", "Bücher/Äpfel.txt", "a.", "a..b.txt", "..a", ".a/b"] {
            assert_eq!(check_path(good), Ok(()), "{good}");
        }
        for bad in
            ["", "/a", "a//b", "a/", "../a", "a/../b", "..", ".", "./a", "a/./b", "a\\b", "a\nb", "A\u{308}pfel.txt"]
        {
            assert!(check_path(bad).is_err(), "{bad:?}");
        }
        assert!(work(&["a", "b/a"]).to_bytes().is_ok());
        assert!(work(&["Faust.txt", "faust.TXT"]).to_bytes().is_err());
        assert!(work(&["a", "A/b"]).to_bytes().is_err());
        assert!(work(&[]).to_bytes().is_err());
    }

    #[test]
    fn a_manifest_is_read_as_it_was_written_and_only_so() {
        let manifest = work(&["a.txt"]);
        let bytes = manifest.to_bytes().unwrap();
        assert_eq!(Manifest::read(&bytes).unwrap(), manifest);
        let spaced = [b" ".as_slice(), &bytes].concat();
        assert_eq!(Manifest::read(&spaced), Err(WorkError::NotCanonical));
        let text = String::from_utf8(bytes).unwrap();
        assert!(Manifest::read(text.replace("neforgeso_work", "neforgeso_book").as_bytes()).is_err());
        assert_eq!(Manifest::read(text.replace("\"v\":0", "\"v\":1").as_bytes()), Err(WorkError::Version(1)));
        assert!(Manifest::read(text.replace("\"v\":0", "\"new\":true,\"v\":0").as_bytes()).is_err(), "unsorted");
        assert!(
            Manifest::read(text.replace("\"type\"", "\"later\":true,\"type\"").as_bytes()).is_ok(),
            "unknown members"
        );
    }
}
