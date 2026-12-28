// SPDX-License-Identifier: AGPL-3.0-or-later
//! Every command and query of neforgeso. Interfaces call these and nothing below.
//!
//! A library is a folder: `neforgeso/v0/` as in the protocol, and beside it what only this device knows – `own.json` (the
//! catalogue kept here), `draft.json` (works not published yet), `contradictions.json` and `lock`. Copies get only the first.

mod secrets;
mod transfer;

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use kernoid_blob::BlobError;
use kernoid_core::{Sha256Hash, to_canonical_vec};
use kernoid_crypt::{RecoveryCode, pq::HybridKeys, signed::Signed};
use kernoid_runtime::{
    bail, ensure,
    error::{Context, Error, Result},
};
use neforgeso_core::{
    DOMAIN, VERSION,
    catalogue::{Class, Right},
    follow::{Head, taken},
    list,
    work::{File, Manifest, check_path},
};
use neforgeso_store::{Folder, StoreError, read_up_to, write_file};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};

pub use neforgeso_core::catalogue::Entry;
pub use neforgeso_epub::Report as Book;
pub use neforgeso_store::Condition;
pub use secrets::Secrets;
pub use transfer::{Became, Report, Work, Works};
use transfer::{Target, condition, keep_branch, keys_in, still_contradict, transfer};

/// The largest of the device's own files that is read.
const MAX_LOCAL: u64 = 64 << 20;

/// A library on this device. Only one program at a time opens it.
#[derive(Debug)]
pub struct Library {
    home: PathBuf,
    folder: Folder,
    secrets: Secrets,
    _lock: fs::File,
}

/// What is said about a work when it is added.
#[derive(Debug, Clone, Default)]
pub struct Details {
    pub title: String,
    pub by: Vec<String>,
    pub lang: Vec<String>,
    pub made: Option<String>,
    /// `text` or `scan`.
    pub kind: String,
    /// `machine`, `corrected` or `checked`.
    pub stage: Option<String>,
    /// `public-domain`, `consent`, `unknown`, or a licence by its SPDX name.
    pub rights: String,
    /// The country the rights are for (ISO 3166-1), or `*`.
    pub place: String,
}

/// What became of files that were to be added.
#[derive(Debug, Clone)]
pub enum Added {
    /// They are a work of the library now. With what could be better in its books, by file name.
    Taken(Work, Vec<(String, Book)>),
    /// Nothing was taken in: these books do not keep the profile for EPUB (`docs/epub.md`).
    Refused(Vec<(String, Book)>),
}

/// A catalogue in the library.
#[derive(Debug, Clone)]
pub struct Listed {
    pub list: Sha256Hash,
    pub name: String,
    /// Whether it is kept on this device.
    pub own: bool,
    pub state: Option<(u64, u64)>,
    pub entries: Vec<Entry>,
    /// Whether two of its states, or two changes of its key, contradict each other. Then it stands still.
    pub contradiction: bool,
}

/// A catalogue in a copy that is not in the library: its id and its name, if it can be read.
pub type Unknown = (Sha256Hash, Result<String>);

/// What [`Library::check`] found.
#[derive(Debug, Clone)]
pub struct Checked {
    pub list: Sha256Hash,
    pub name: String,
    pub state: Option<(u64, u64)>,
    /// Why the catalogue itself is not in order.
    pub wrong: Option<String>,
    pub works: Works,
}

/// A new key, not in use before the recovery code has been shown and [`Library::commit`] is called.
#[derive(Debug)]
pub struct NewKey {
    /// To be written down: it is shown once and kept nowhere.
    pub code: RecoveryCode,
    pub list: Sha256Hash,
    /// Whether the key before agreed. Without a key before, true.
    pub planned: bool,
    keys: HybridKeys,
    signed: Signed,
    changes: Vec<Sha256Hash>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Contradiction {
    list: Sha256Hash,
    other: Sha256Hash,
    shared: Option<Sha256Hash>,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_millis() as u64)
}

impl Library {
    /// Opens the library in `home`, or makes an empty one.
    pub fn open(home: &Path, secrets: Secrets) -> Result<Self> {
        fs::create_dir_all(home).with_context(|| format!("{} cannot be made", home.display()))?;
        let lock =
            fs::File::create(home.join("lock")).with_context(|| format!("{} is not writable", home.display()))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => bail!("another nefo is at work in {}", home.display()),
            Err(fs::TryLockError::Error(e)) => return Err(e).context("the library cannot be locked"),
        }
        let folder = Folder::create(home)?;
        folder.tidy()?;
        Ok(Library { home: home.to_owned(), folder, secrets, _lock: lock })
    }

    /// The id of the catalogue kept here.
    fn own(&self) -> Result<Sha256Hash> {
        self.local("own.json")?.context("no catalogue is kept here yet: `nefo init` makes one")
    }

    fn local<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
        let path = self.home.join(name);
        let Some(bytes) = read_up_to(&path, MAX_LOCAL)? else { return Ok(None) };
        serde_json::from_slice(&bytes).map(Some).with_context(|| format!("{} is damaged", path.display()))
    }

    fn set_local(&self, name: &str, value: &(impl Serialize + ?Sized)) -> Result<()> {
        Ok(write_file(&self.home.join(name), &to_canonical_vec(value)?)?)
    }

    fn draft(&self) -> Result<Vec<Entry>> {
        Ok(self.local("draft.json")?.unwrap_or_default())
    }

    fn head(&self, list: &Sha256Hash) -> Result<Option<Head>> {
        let Some(id) = self.folder.state(list)? else { return Ok(None) };
        Ok(Some(taken(&self.folder, &id).context("the own copy of the catalogue is damaged")?))
    }

    /// The contradictions of a list that no change of key has settled, those included that `copy` knows.
    fn contradictions(&self, list: &Sha256Hash, copy: &Folder) -> Result<Vec<Contradiction>> {
        let mut known: Vec<Contradiction> = self.local("contradictions.json")?.unwrap_or_default();
        known.retain(|one| one.list == *list && still_contradict(copy, &self.folder, list, &one.other, now_ms()));
        Ok(known)
    }

    fn remember(&self, contradiction: Contradiction) -> Result<()> {
        let mut known: Vec<Contradiction> = self.local("contradictions.json")?.unwrap_or_default();
        if !known.contains(&contradiction) {
            known.push(contradiction);
            self.set_local("contradictions.json", &known)?;
        }
        Ok(())
    }

    /// Makes a catalogue. It is there after [`Library::commit`].
    pub fn init(&self, name: &str) -> Result<NewKey> {
        ensure!(!name.trim().is_empty(), "the catalogue needs a name");
        if let Some(own) = self.local::<Sha256Hash>("own.json")? {
            bail!("a catalogue is already kept here: {own}");
        }
        let (keys, code) = (HybridKeys::generate(DOMAIN), RecoveryCode::generate());
        let recovery = HybridKeys::from_seed(DOMAIN, code.0);
        let signed = list::found(&keys, recovery.verifying(), name.trim(), now_ms());
        Ok(NewKey { code, list: signed.id(), planned: true, keys, signed, changes: vec![] })
    }

    /// Changes the key of a catalogue with its recovery code – the one kept here, or `list`, which then is. If the key
    /// is not on this device, only `emergency` allows it: such a change is void if the keeper makes one with both keys.
    pub fn change_key(&self, list: Option<Sha256Hash>, code: &str, emergency: bool) -> Result<NewKey> {
        let list = list.map_or_else(|| self.own(), Ok)?;
        let code: RecoveryCode = code.trim().parse().map_err(|_| Error::msg("this is not a recovery code"))?;
        let (_, _, keys) = keys_in(&self.folder, &list)?;
        ensure!(keys.disputed.is_empty(), "two changes of key contradict each other; the list stands still");
        let recovery = HybridKeys::from_seed(DOMAIN, code.0);
        ensure!(recovery.verifying().id() == keys.newest().recovery, "this is not the recovery code of this catalogue");
        let current = self.secrets.get(&keys.newest().key.id())?;
        ensure!(
            current.is_some() || emergency,
            "the catalogue's key is not on this device. Change it where it is, or, if it is lost, with --emergency"
        );
        let head = self.head(&list)?;
        let (new, code) = (HybridKeys::generate(DOMAIN), RecoveryCode::generate());
        let next = HybridKeys::from_seed(DOMAIN, code.0);
        let pair = (new.verifying(), next.verifying());
        let signed = list::change_key(&keys, &recovery, current.as_ref(), pair, head.as_ref(), now_ms());
        let mut changes: Vec<Sha256Hash> = keys.epochs()[1..].iter().map(|epoch| epoch.id).collect();
        changes.push(signed.id());
        Ok(NewKey { code, list, planned: current.is_some(), keys: new, signed, changes })
    }

    /// Puts a new key to use.
    pub fn commit(&self, new: NewKey) -> Result<()> {
        // The key first: a key nothing names does no harm, a name without its key would.
        self.secrets.set(&new.keys)?;
        self.folder.put_signed(&new.signed)?;
        self.folder.set_keys(&new.list, &new.changes)?;
        self.set_local("own.json", &new.list)
    }

    /// Takes files as one work into the library and notes it for the next state. The same files again correct what is said
    /// about them. A book in EPUB has to keep the strict profile; no file is ever changed.
    pub fn add(&self, files: &[PathBuf], details: &Details) -> Result<Added> {
        let own = self.own()?;
        let right = right(details)?;
        ensure!(!details.title.trim().is_empty(), "the work needs a title");
        ensure!(matches!(details.kind.as_str(), "text" | "scan"), "the kind is `text` or `scan`");
        if let Some(stage) = &details.stage {
            ensure!(details.kind == "text", "only a text has a stage");
            ensure!(
                matches!(stage.as_str(), "machine" | "corrected" | "checked"),
                "the stage is `machine`, `corrected` or `checked`"
            );
        }
        // Looked at before any is copied.
        let mut named = BTreeMap::new();
        for path in files {
            let name = path.file_name().and_then(|name| name.to_str());
            let name = name.with_context(|| format!("{} has no name that can be written down", path.display()))?;
            // macOS may give names in another form.
            let name = kernoid_codec::idna::nfc(name);
            check_path(&name).map_err(|why| Error::msg(format!("the name {name:?} {why}")))?;
            let media = media(path, &name)?;
            ensure!(named.insert(name.clone(), (path, media)).is_none(), "two files are called {name:?}");
        }
        let mut books = BTreeMap::new();
        for (name, (path, media)) in &named {
            if *media == EPUB {
                let size = fs::metadata(path).with_context(|| format!("{} cannot be read", path.display()))?.len();
                ensure!(size <= neforgeso_epub::MAX_BOOK as u64, "{name} is too large to be checked");
                let bytes = fs::read(path).with_context(|| format!("{} cannot be read", path.display()))?;
                books.insert(name.clone(), (Sha256Hash::of(&bytes), neforgeso_epub::check(&bytes)));
            }
        }
        if books.values().any(|(_, book)| !book.refused.is_empty()) {
            books.retain(|_, (_, book)| !book.refused.is_empty());
            return Ok(Added::Refused(books.into_iter().map(|(name, (_, book))| (name, book)).collect()));
        }
        let mut manifest = Manifest { v: VERSION, files: Vec::new(), previous: None };
        for (name, (path, media)) in named {
            let (sha256, size, tree) = self.folder.take_file(path).map_err(|e| match e {
                StoreError::Blob(BlobError::Mismatch { .. } | BlobError::TooLarge(_)) => {
                    Error::msg(format!("{} changed while it was read", path.display()))
                }
                e => e.into(),
            })?;
            let same = books.get(&name).is_none_or(|(checked, _)| *checked == sha256);
            ensure!(same, "{} changed while it was read", path.display());
            manifest.files.push(File { path: name, media: media.into(), size, sha256, tree });
        }
        let bytes = manifest.to_bytes()?;
        let size = manifest.total(bytes.len()).context("the work is too large")?;
        let work = self.folder.put_bytes(&bytes)?;

        let mut draft = self.draft()?;
        let before = draft.iter().find(|entry| entry.work == work).cloned();
        let before = match before {
            Some(entry) => Some(entry),
            None => self.head(&own)?.and_then(|mut head| head.entries.entries.remove(&work)),
        };
        // What is recorded for other countries stays.
        let mut rights: Vec<Right> = before.as_ref().map(|entry| entry.rights.clone()).unwrap_or_default();
        rights.retain(|one| one.place != right.place);
        rights.push(right);
        let entry = Entry {
            work,
            title: details.title.trim().to_owned(),
            by: details.by.clone(),
            lang: details.lang.clone(),
            made: details.made.clone(),
            kind: details.kind.clone(),
            stage: details.stage.clone(),
            size,
            class: Class::of(size),
            changed: 0,
            rights,
            more: before.map(|entry| entry.more).unwrap_or_default(),
        };
        let added = Work::of(&entry);
        draft.retain(|entry| entry.work != work);
        draft.push(entry);
        self.set_local("draft.json", &draft)?;
        books.retain(|_, (_, book)| !book.hints.is_empty());
        Ok(Added::Taken(added, books.into_iter().map(|(name, (_, book))| (name, book)).collect()))
    }

    /// Signs a new state with what was added since the last one.
    pub fn publish(&self) -> Result<(u64, usize)> {
        let own = self.own()?;
        let (founding, _, keys) = keys_in(&self.folder, &own)?;
        ensure!(keys.disputed.is_empty(), "two changes of key contradict each other; the list stands still");
        ensure!(
            self.contradictions(&own, &self.folder)?.is_empty(),
            "two states of the catalogue contradict each other. If somebody has the key, change it: `nefo key change`"
        );
        let head = self.head(&own)?;
        let draft = self.draft()?;
        let mut entries = head.as_ref().map(|head| head.entries.clone()).unwrap_or_default();
        entries.entries.extend(draft.into_iter().map(|entry| (entry.work, entry)));
        let new_key = head.as_ref().is_some_and(|head| *head.signed.key() != keys.newest().key.id());
        let same = head.as_ref().is_some_and(|head| {
            let mut renewed = entries.clone();
            renewed.renew(head.state.number + 1, Some(&head.entries));
            renewed == head.entries
        });
        ensure!(!entries.entries.is_empty(), "there is nothing to publish yet: `nefo add` takes works in");
        ensure!(new_key || !same, "there is nothing new to publish");
        let signer = self.secrets.get(&keys.newest().key.id())?;
        let signer = signer.context("the catalogue's key is not on this device")?;
        let published = list::publish(&signer, &keys, &founding, head.as_ref(), entries, now_ms());
        let (state, content) = (&published.head.state, &published.head.entries);
        let before = head.as_ref().map(|head| (head.state.number, &head.entries));
        content.check_after(state.number, before).context("readers would refuse this state")?;
        for bytes in published.parts.parts.iter().chain([&published.parts.index]) {
            self.folder.put_bytes(bytes)?;
        }
        self.folder.put_signed(&published.signed)?;
        self.folder.set_state(&own, Some(&published.head.id))?;
        self.set_local("draft.json", &Vec::<Entry>::new())?;
        Ok((state.number, content.entries.len()))
    }

    /// The catalogues in the library, and the works waiting to be published.
    pub fn list(&self) -> Result<(Vec<Listed>, Vec<Entry>)> {
        let own: Option<Sha256Hash> = self.local("own.json")?;
        let mut listed = Vec::new();
        for list in self.folder.lists()? {
            let (_, name, keys) = keys_in(&self.folder, &list)?;
            let head = self.head(&list)?;
            listed.push(Listed {
                list,
                name,
                own: own == Some(list),
                state: head.as_ref().map(|head| (head.state.number, head.signed.event().time.wall_ms)),
                contradiction: !keys.disputed.is_empty() || !self.contradictions(&list, &self.folder)?.is_empty(),
                entries: head.map(|head| head.entries.entries.into_values().collect()).unwrap_or_default(),
            });
        }
        Ok((listed, self.draft()?))
    }

    /// Reads everything in the library, or in a copy, and compares every hash.
    pub fn check(&self, copy: Option<&Path>) -> Result<(Vec<Checked>, Works)> {
        let folder = copy.map_or_else(|| Ok(self.folder.clone()), Folder::open)?;
        let mut checked = Vec::new();
        for list in folder.lists()? {
            checked.push(check_list(&folder, &list));
        }
        let mut draft = Works::default();
        if copy.is_none() {
            check_works(&folder, self.draft()?.iter(), &mut draft);
        }
        Ok((checked, draft))
    }

    /// Writes the whole library into a folder, or brings the copy there up to date.
    pub fn copy(&self, place: &Path) -> Result<Vec<Report>> {
        // Before the folder is made: without a state there is nothing to copy.
        let mut lists = Vec::new();
        for list in self.folder.lists()? {
            if self.folder.state(&list)?.is_some() {
                lists.push(list);
            }
        }
        ensure!(!lists.is_empty(), "there is nothing to copy yet: `nefo publish` makes the first state");
        let copy = Folder::create(place)?;
        ensure!(!copy.is(&self.folder), "this is the library itself");
        copy.tidy()?;
        let mut reports = Vec::new();
        for list in lists {
            let theirs = copy.state(&list).ok().flatten();
            let report = transfer(&self.folder, &copy, &list, Target::Copy, now_ms())?;
            if let (Became::Contradiction { shared, .. }, Some(other)) = (&report.became, theirs) {
                keep_branch(&copy, &self.folder, &list, &other)?;
                self.remember(Contradiction { list, other, shared: *shared })?;
            }
            reports.push(report);
        }
        Ok(reports)
    }

    /// Takes over what a copy has that is new, and replaces damaged works. A catalogue that is not in the library yet is
    /// taken only if `new` names it; the others are returned with their names.
    pub fn follow(&self, place: &Path, new: Option<Sha256Hash>) -> Result<(Vec<Report>, Vec<Unknown>)> {
        let copy = Folder::open(place)?;
        ensure!(!copy.is(&self.folder), "this is the library itself");
        let known = self.folder.lists()?;
        let there = copy.lists()?;
        if let Some(new) = new {
            ensure!(there.contains(&new), "there is no catalogue {new} in {}", place.display());
        }
        let (mut reports, mut unknown) = (Vec::new(), Vec::new());
        for list in there {
            if !known.contains(&list) && new != Some(list) {
                unknown.push((list, keys_in(&copy, &list).map(|(_, name, _)| name)));
                continue;
            }
            reports.push(match self.follow_one(&copy, &list) {
                Ok(report) => report,
                Err(e) => Report {
                    list,
                    name: keys_in(&self.folder, &list).map(|(_, name, _)| name).unwrap_or_default(),
                    state: None,
                    became: Became::Refused(format!("{e:#}")),
                    taken_back: false,
                    works: Works::default(),
                },
            });
        }
        Ok((reports, unknown))
    }

    fn follow_one(&self, copy: &Folder, list: &Sha256Hash) -> Result<Report> {
        if let Some(one) = self.contradictions(list, copy)?.first() {
            let (_, name, _) = keys_in(&self.folder, list)?;
            let became = Became::Contradiction { other: one.other, shared: one.shared };
            let state = self.head(list)?.map(|head| (head.state.number, head.signed.event().time.wall_ms));
            return Ok(Report { list: *list, name, state, became, taken_back: false, works: Works::default() });
        }
        let report = transfer(copy, &self.folder, list, Target::Own, now_ms())?;
        if let Became::Contradiction { other, shared } = report.became {
            keep_branch(copy, &self.folder, list, &other)?;
            self.remember(Contradiction { list: *list, other, shared })?;
        }
        Ok(report)
    }
}

fn check_works<'a>(folder: &Folder, entries: impl Iterator<Item = &'a Entry>, works: &mut Works) {
    for entry in entries {
        match condition(folder, entry) {
            Condition::Whole => works.whole += 1,
            other => works.lacking.push((Work::of(entry), other)),
        }
    }
}

fn check_list(folder: &Folder, list: &Sha256Hash) -> Checked {
    let mut checked = Checked { list: *list, name: String::new(), state: None, wrong: None, works: Works::default() };
    let mut look = || -> Result<()> {
        let (_, name, keys) = keys_in(folder, list)?;
        checked.name = name;
        let Some(tip) = folder.state(list)? else {
            return Err(Error::msg("no state: nothing is published yet, or a copy did not get to its end"));
        };
        // From the start, so that every state is read.
        let followed = neforgeso_core::follow::follow(folder, &keys, None, &tip, now_ms())?;
        let neforgeso_core::follow::Outcome::Taken { head, .. } = followed.outcome else {
            return Err(Error::msg("a change of key made the state void"));
        };
        checked.state = Some((head.state.number, head.signed.event().time.wall_ms));
        check_works(folder, head.entries.entries.values(), &mut checked.works);
        Ok(())
    };
    if let Err(e) = look() {
        checked.wrong = Some(format!("{e:#}"));
    }
    checked
}

fn right(details: &Details) -> Result<Right> {
    let place = details.place.clone();
    let country = place.len() == 2 && place.bytes().all(|b| b.is_ascii_uppercase());
    ensure!(place == "*" || country, "the country is two capital letters, as in ISO 3166-1, or `*`");
    let mut more = Map::new();
    let status = match details.rights.as_str() {
        known @ ("public-domain" | "consent" | "unknown") => known,
        licence if licence.bytes().all(|b| b.is_ascii_alphanumeric() || b"-.+".contains(&b)) && !licence.is_empty() => {
            more.insert("licence".into(), Value::from(licence));
            "licence"
        }
        _ => bail!("the rights are `public-domain`, `consent`, `unknown` or the SPDX name of a licence"),
    };
    Ok(Right { place, status: status.into(), since: None, more })
}

const EPUB: &str = "application/epub+zip";

/// The format of a file: EPUB, PDF or text. What is inside a PDF is not checked yet.
fn media(path: &Path, name: &str) -> Result<&'static str> {
    use std::io::Read;
    let extension = name.rsplit_once('.').map(|(_, extension)| extension.to_ascii_lowercase()).unwrap_or_default();
    let cannot = || format!("{} cannot be read", path.display());
    ensure!(fs::metadata(path).with_context(cannot)?.is_file(), "{} is not a file", path.display());
    let mut file = fs::File::open(path).with_context(cannot)?;
    let begins = |file: &mut fs::File, with: &[u8]| -> Result<bool> {
        let mut start = Vec::new();
        file.take(with.len() as u64).read_to_end(&mut start).with_context(cannot)?;
        Ok(start == with)
    };
    let text = match extension.as_str() {
        "epub" => {
            ensure!(begins(&mut file, b"PK\x03\x04")?, "{name} is not an EPUB");
            return Ok(EPUB);
        }
        "pdf" => {
            ensure!(begins(&mut file, b"%PDF-")?, "{name} is not a PDF");
            return Ok("application/pdf");
        }
        "md" | "markdown" => "text/markdown",
        "html" | "htm" => "text/html",
        "json" => "application/json",
        "xml" => "application/xml",
        "csv" => "text/csv",
        _ => "text/plain",
    };
    ensure!(is_text(file).with_context(cannot)?, "{name} is neither EPUB nor PDF nor plain text in UTF-8");
    Ok(text)
}

/// Whether a file is UTF-8 without the characters no text has.
fn is_text(mut file: fs::File) -> std::io::Result<bool> {
    use std::io::Read;
    let mut left = Vec::new();
    loop {
        let read = (&mut file).take(1 << 20).read_to_end(&mut left)?;
        let good = match std::str::from_utf8(&left) {
            Ok(_) => left.len(),
            // A character may be cut by the end of what was read, but not by the end of the file.
            Err(e) if e.error_len().is_none() && read > 0 => e.valid_up_to(),
            Err(_) => return Ok(false),
        };
        if left[..good].contains(&0) {
            return Ok(false);
        }
        left.drain(..good);
        if read == 0 {
            return Ok(true);
        }
    }
}
