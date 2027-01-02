// SPDX-License-Identifier: AGPL-3.0-or-later
//! Every command and query of neforgeso. Interfaces call these and nothing below.
//!
//! A library is a folder: `neforgeso/v0/` as in the protocol, and beside it what only this device knows – `own.json` (the
//! catalogue kept here), `draft.json` (works not published yet), `contradictions.json`, `known.json` (since when which change
//! of key has been followed) and `lock`. Copies get only the first.

mod known;
mod notice;
mod secrets;
mod shelf;
mod transfer;

use std::{
    collections::{BTreeMap, BTreeSet},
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
    DOMAIN, Source, VERSION,
    catalogue::{Catalogue, Class, Right},
    follow::{self, Head, Outcome, taken},
    keys::Keys,
    list::{self, ENDS_MOST, State},
    work::{File, Manifest, check_path},
};
use neforgeso_store::{Folder, StoreError, read_up_to, write_file};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};

use known::Known;
pub use neforgeso_core::{catalogue::Entry, list::STATES_MOST, work::File as WorkFile};
pub use neforgeso_epub::{Book as OpenBook, Place, Report as Book, way_out};
pub use neforgeso_store::Condition;
pub use notice::Notice;
pub use secrets::Secrets;
pub use shelf::{EXIT, Shelf, Unreadable};
pub use transfer::{Became, Report, Work, Works};
use transfer::{
    Relation, Target, answering, condition, joined, joins, keep_branches, keep_changes, keys_in, led_to, passed_by,
    relation, relations, told_by, transfer, turned_up, with_room,
};

/// The largest of the device's own files that is read.
const MAX_LOCAL: u64 = 64 << 20;
/// A change of key shortens a list with more states than this.
const LONG: u64 = 1000;
/// The longest name of a catalogue, in bytes.
const MAX_NAME: usize = 1000;

/// A library on this device. Only one program at a time opens it.
#[derive(Debug)]
pub struct Library {
    home: PathBuf,
    folder: Folder,
    secrets: Secrets,
    /// None for a library that is only read.
    _lock: Option<fs::File>,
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
    /// What is not as usual about it.
    pub notices: Vec<Notice>,
    /// The works that do not stand in both of its versions. What they say is not settled yet.
    pub disputed: BTreeSet<Sha256Hash>,
    /// Why it cannot be read.
    pub wrong: Option<String>,
}

impl Listed {
    /// Whether nothing newer is taken over, because versions of it or changes of its key contradict each other.
    pub fn stands_still(&self) -> bool {
        self.notices.iter().any(|notice| notice.stands_still())
    }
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
    /// The last state that counts with the key before.
    last: Option<Sha256Hash>,
    /// Works that wait for the next state from then on.
    waiting: Option<Vec<Entry>>,
}

impl NewKey {
    /// Whether the list goes on from an early state. Then a state with all works has to follow at once.
    pub fn shortens(&self) -> bool {
        self.waiting.is_some()
    }
}

/// A state that was signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resolved {
    pub number: u64,
    pub works: usize,
    /// How many branches had no entries here, so that works of theirs may be missing.
    pub missing: usize,
}

/// Works waiting for the next state, and the catalogue they are for.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Draft {
    list: Sha256Hash,
    entries: Vec<Entry>,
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
        Ok(Library { home: home.to_owned(), folder, secrets, _lock: Some(lock) })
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

    /// The works waiting to be published in the own catalogue. What already stands there is left out: a program that was
    /// stopped while it published may have left it.
    fn draft(&self) -> Result<Vec<Entry>> {
        let Some(own) = self.local::<Sha256Hash>("own.json")? else { return Ok(Vec::new()) };
        let Some(draft) = self.local::<Draft>("draft.json")?.filter(|draft| draft.list == own) else {
            return Ok(Vec::new());
        };
        let mut entries = draft.entries;
        if let Ok(Some(head)) = self.head(&own) {
            let mut renewed = Catalogue { entries: entries.iter().map(|entry| (entry.work, entry.clone())).collect() };
            renewed.renew(head.state.number + 1, Some(&head.entries));
            entries.retain(|entry| head.entries.entries.get(&entry.work) != renewed.entries.get(&entry.work));
        }
        Ok(entries)
    }

    fn set_draft(&self, list: Sha256Hash, entries: Vec<Entry>) -> Result<()> {
        self.set_local("draft.json", &Draft { list, entries })
    }

    fn head(&self, list: &Sha256Hash) -> Result<Option<Head>> {
        let Some(id) = self.folder.state(list)? else { return Ok(None) };
        Ok(Some(taken(&self.folder, &id).context("the own copy of the catalogue is damaged")?))
    }

    fn known(&self, list: &Sha256Hash) -> Result<Known> {
        let mut all: BTreeMap<Sha256Hash, Known> = self.local("known.json")?.unwrap_or_default();
        Ok(all.remove(list).unwrap_or_default())
    }

    fn set_known(&self, list: &Sha256Hash, known: Known) -> Result<()> {
        let mut all: BTreeMap<Sha256Hash, Known> = self.local("known.json")?.unwrap_or_default();
        if all.get(list) == Some(&known) {
            return Ok(());
        }
        all.insert(*list, known);
        self.set_local("known.json", &all)
    }

    /// Notes the state the library has now, if it is the newest of its key. Gives its key and its time.
    fn note_tip(&self, list: &Sha256Hash, known: &mut Known) -> Option<(Sha256Hash, u64)> {
        let id = self.folder.state(list).ok().flatten()?;
        let json = self.folder.signed(&id).ok().flatten()?;
        let (signed, state) = list::read::<State>(&json, &id).ok()?;
        known.took(*signed.key(), state.number, id);
        Some((*signed.key(), signed.event().time.wall_ms))
    }

    fn keys(&self, list: &Sha256Hash) -> Result<(Signed, String, Keys)> {
        let known = self.known(list)?;
        // A list of names that is damaged does no harm if this device remembers them.
        let named = match self.folder.keys(list) {
            Err(e) if known.changes.is_empty() => return Err(e.into()),
            named => named.unwrap_or_default(),
        };
        keys_in(&self.folder, list, named, &known)
    }

    /// The branches of a list this device has in mind, settled or not.
    fn in_mind(&self, list: &Sha256Hash) -> Result<Vec<Contradiction>> {
        let mut all: Vec<Contradiction> = self.local("contradictions.json")?.unwrap_or_default();
        all.retain(|one| one.list == *list);
        Ok(all)
    }

    /// The contradictions of a list that are not settled yet, with what `copy` knows, too. Among them are branches that were
    /// joined while nobody had their entries, if these have turned up and the own state lacks a work.
    fn contradictions(&self, list: &Sha256Hash, copy: &Folder) -> Result<Vec<Contradiction>> {
        Ok(self.open_ends(list, copy)?.into_iter().map(|(one, _)| one).collect())
    }

    /// The same, with what each of them is about.
    fn open_ends(&self, list: &Sha256Hash, copy: &Folder) -> Result<Vec<(Contradiction, Notice)>> {
        let (all, known) = (self.in_mind(list)?, self.known(list)?);
        let ends: Vec<Sha256Hash> = all.iter().map(|one| one.other).collect();
        let found = relations(copy, &self.folder, list, &ends, &known, now_ms());
        let open = all.into_iter().zip(found).filter_map(|(one, found)| match found {
            Relation::Agree => None,
            Relation::Contradict(_) => Some((one, Notice::Versions)),
            Relation::Faulty => Some((one, Notice::Faulty)),
            // What cannot be told stays a contradiction.
            Relation::Unclear => Some((one, Notice::Unclear)),
        });
        let mut open: Vec<(Contradiction, Notice)> = open.collect();
        for (other, lacking, shared) in
            turned_up(copy, &self.folder, list, &known.unchecked, &known).unwrap_or_default()
        {
            if lacking > 0 && open.iter().all(|(one, _)| one.other != other) {
                open.push((Contradiction { list: *list, other, shared }, Notice::Lacking));
            }
        }
        Ok(open)
    }

    /// Keeps the branches that end with `ends`, as long as there is room beside those of contradictions that last. Of any
    /// other only the end itself is kept: what is missing before it holds the reader back like the whole branch. Whoever
    /// forgot it would go on with one of two branches, and which one would depend on the order.
    fn keep(&self, copy: &Folder, list: &Sha256Hash, ends: &[Sha256Hash], known: &Known) -> Result<()> {
        if ends.is_empty() {
            return Ok(());
        }
        let mut all: Vec<Sha256Hash> = self.contradictions(list, copy)?.iter().map(|one| one.other).collect();
        let new: Vec<Sha256Hash> = ends.iter().filter(|end| !all.contains(end)).copied().collect();
        all.extend(new);
        with_room(copy, &self.folder, list, &led_to(&self.folder, list), &mut all);
        let (kept, left): (Vec<Sha256Hash>, Vec<Sha256Hash>) = ends.iter().partition(|end| all.contains(end));
        for json in left.iter().filter_map(|end| copy.signed(end).ok().flatten()) {
            self.folder.put_signed(&Signed::read(&json).map_err(|e| Error::msg(format!("{e}")))?)?;
        }
        keep_branches(copy, &self.folder, list, &kept, known)
    }

    /// To how many states the newest one of the catalogue kept here leads. A list may have 10,000.
    pub fn states(&self) -> Result<usize> {
        let own = self.own()?;
        let keys = self.keys(&own)?.2;
        Ok(self.folder.state(&own)?.map_or(0, |tip| follow::states(&self.folder, &keys, &tip)))
    }

    /// The works of the own state that a branch it contradicts does not have.
    fn disputed(&self, head: &Head, contradictions: &[Contradiction]) -> BTreeSet<Sha256Hash> {
        let mut disputed = BTreeSet::new();
        // What was joined before disputes nothing, whatever its entries turned out to be.
        let joined = led_to(&self.folder, &head.state.list);
        for one in contradictions.iter().filter(|one| !joined.contains(&one.other)) {
            if let Ok(other) = taken(&self.folder, &one.other) {
                disputed.extend(head.entries.without(&other.entries));
                continue;
            }
            // Nobody has its entries: then it is all that came after the last state both have.
            let shared = one.shared.and_then(|id| Some((self.folder.signed(&id).ok()??, id)));
            let shared = shared.and_then(|(json, id)| Some(list::read::<State>(&json, &id).ok()?.1.number));
            let after = head.entries.entries.values().filter(|entry| entry.changed > shared.unwrap_or(0));
            disputed.extend(after.map(|entry| entry.work));
        }
        disputed
    }

    /// The ends of the branches that these states of a copy tell of. What is in mind already is an end, and is not read again.
    fn told_by(
        &self,
        copy: &Folder,
        list: &Sha256Hash,
        states: BTreeSet<Sha256Hash>,
        known: &Known,
    ) -> Result<BTreeSet<Sha256Hash>> {
        let mind: BTreeSet<Sha256Hash> = self.in_mind(list)?.iter().map(|one| one.other).collect();
        let (mut ends, new): (BTreeSet<_>, BTreeSet<_>) = states.into_iter().partition(|id| mind.contains(id));
        if !new.is_empty() {
            ends.extend(told_by(copy, &self.folder, list, new, known));
        }
        Ok(ends)
    }

    /// Learns of branches that a copy names: each is only a hint, and counts if it contradicts the own state. Its newest
    /// state is kept as well if it was refused because it breaks a rule. Whoever forgot it would take another one in its
    /// place, and part from those who saw no fault in it.
    fn hear_of_branches(&self, copy: &Folder, list: &Sha256Hash) -> Result<()> {
        let known = self.known(list)?;
        let own = led_to(&self.folder, list);
        let mut named = BTreeSet::from_iter(copy.branches(list));
        if let Ok(Some(tip)) = copy.state(list)
            && relation(copy, &self.folder, list, &tip, &known, now_ms()) == Relation::Faulty
        {
            self.keep(copy, list, &[tip], &known)?;
            self.remember(list, vec![Contradiction { list: *list, other: tip, shared: self.folder.state(list)? }])?;
            named.extend(joined(copy, &tip));
        }
        named.extend(copy.state(list).ok().flatten());
        // One that cannot be judged says that there are branches, even if only one of them is here and goes on from the own
        // state.
        for id in named.iter().filter(|id| !own.contains(id) && joins(copy, list, id, &own)) {
            if relation(copy, &self.folder, list, id, &known, now_ms()) != Relation::Unclear {
                continue;
            }
            let ends = self.told_by(copy, list, BTreeSet::from([*id]), &known)?;
            let ends: Vec<Sha256Hash> = ends.into_iter().filter(|end| !own.contains(end)).collect();
            self.keep(copy, list, &ends, &known)?;
            let shared = self.folder.state(list)?;
            self.remember(list, ends.into_iter().map(|other| Contradiction { list: *list, other, shared }).collect())?;
        }
        let mut named = self.told_by(copy, list, named, &known)?;
        let there = named.clone();
        // Those that go on from the own state may contradict one that is in mind already.
        named.extend(self.in_mind(list)?.iter().map(|one| one.other));
        let named: Vec<Sha256Hash> = named.into_iter().filter(|other| !own.contains(other)).collect();
        let found = relations(copy, &self.folder, list, &named, &known, now_ms());
        let found: Vec<Contradiction> = (named.into_iter().zip(found))
            .filter_map(|(other, found)| match found {
                Relation::Contradict(shared) => Some(Contradiction { list: *list, other, shared }),
                _ => None,
            })
            .collect();
        let ends: Vec<Sha256Hash> = found.iter().map(|one| one.other).filter(|end| there.contains(end)).collect();
        self.keep(copy, list, &ends, &known)?;
        self.remember(list, found)?;
        self.compare_late(copy, list)
    }

    /// Compares the own state with branches that were joined while nobody had their entries, if `copy` or the library has
    /// these now. If it has all their works, they are done with.
    fn compare_late(&self, copy: &Folder, list: &Sha256Hash) -> Result<()> {
        let mut known = self.known(list)?;
        for (end, lacking, _) in turned_up(copy, &self.folder, list, &known.unchecked, &known)? {
            if lacking > 0 {
                self.keep(copy, list, &[end], &known)?;
            } else {
                known.unchecked.retain(|one| *one != end);
            }
        }
        self.set_known(list, known)
    }

    /// Names in a copy all branches known here or there that contradict its state, and brings them there. So whoever keeps
    /// the catalogue learns of them, also without a network.
    fn hand_on_branches(&self, copy: &Folder, list: &Sha256Hash) -> Result<()> {
        let known = self.known(list)?;
        let there = led_to(copy, list);
        // Those named there already come first: if there are too many, they stay.
        let mut named = copy.branches(list);
        for end in self.folder.state(list)?.into_iter().chain(self.in_mind(list)?.iter().map(|one| one.other)) {
            if !named.contains(&end) {
                named.push(end);
            }
        }
        named.retain(|end| !there.contains(end));
        with_room(&self.folder, copy, list, &there, &mut named);
        let named = parted(&self.folder, copy, list, named, &known);
        keep_branches(&self.folder, copy, list, &named, &known)?;
        Ok(copy.set_branches(list, &named)?)
    }

    /// Keeps branches in mind, at most 100 of a list together with those that were joined without their entries (protocol,
    /// 4.4). If there is no room, what is settled goes first, then one of the latter; else the new one is not kept.
    fn remember(&self, list: &Sha256Hash, mut found: Vec<Contradiction>) -> Result<()> {
        let mut all: Vec<Contradiction> = self.local("contradictions.json")?.unwrap_or_default();
        let (mut mind, others): (Vec<_>, Vec<_>) = all.into_iter().partition(|one| one.list == *list);
        found.retain(|one| mind.iter().all(|known| known.other != one.other));
        if found.is_empty() {
            return Ok(());
        }
        let mut known = self.known(list)?;
        if mind.len() + known.unchecked.len() + found.len() > ENDS_MOST {
            let ends: Vec<Sha256Hash> = mind.iter().chain(&found).map(|one| one.other).collect();
            let passed = passed_by(&self.folder, list, &ends);
            let stands = relations(&self.folder, &self.folder, list, &ends, &known, now_ms());
            let settled = |one: &Contradiction| {
                let at = ends.iter().position(|end| *end == one.other);
                passed.contains(&one.other) || at.is_some_and(|at| stands[at] == Relation::Agree)
            };
            mind.retain(|one| !settled(one));
            found.retain(|one| !settled(one));
        }
        for one in found {
            if mind.len() + known.unchecked.len() >= ENDS_MOST && known.unchecked.pop().is_none() {
                break;
            }
            mind.push(one);
        }
        self.set_known(list, known)?;
        all = others;
        all.append(&mut mind);
        self.set_local("contradictions.json", &all)
    }

    /// Keeps the ends of branches in mind that were settled without their entries, as long as there is room.
    fn remember_unchecked(&self, list: &Sha256Hash, ends: &[Sha256Hash]) -> Result<()> {
        if ends.is_empty() {
            return Ok(());
        }
        let mut all: Vec<Contradiction> = self.local("contradictions.json")?.unwrap_or_default();
        all.retain(|one| one.list != *list || !ends.contains(&one.other));
        let mut known = self.known(list)?;
        for end in ends {
            let many = known.unchecked.len() + all.iter().filter(|one| one.list == *list).count();
            if !known.unchecked.contains(end) && many < ENDS_MOST {
                known.unchecked.push(*end);
            }
        }
        // First what is added: whoever is interrupted between the two forgets nothing.
        self.set_known(list, known)?;
        self.set_local("contradictions.json", &all)
    }

    /// Makes a catalogue. It is there after [`Library::commit`].
    pub fn init(&self, name: &str) -> Result<NewKey> {
        ensure!(!name.trim().is_empty(), "the catalogue needs a name");
        ensure!(name.len() <= MAX_NAME, "the name is too long");
        if let Some(own) = self.local::<Sha256Hash>("own.json")? {
            bail!("a catalogue is already kept here: {own}");
        }
        let (keys, code) = (HybridKeys::generate(DOMAIN), RecoveryCode::generate());
        let recovery = HybridKeys::from_seed(DOMAIN, code.0);
        let signed = list::found(&keys, recovery.verifying(), name.trim(), now_ms());
        Ok(NewKey { code, list: signed.id(), planned: true, keys, signed, changes: vec![], last: None, waiting: None })
    }

    /// Changes the key of a catalogue with its recovery code – the one kept here, or `list`, which then is. If the key
    /// is not on this device, only `emergency` allows it: such a change is void if the keeper makes one with both keys.
    ///
    /// The code may also be one that somebody else has used meanwhile. With the key of that time, which only the keeper
    /// has, the change made here beats theirs. `last` is the number of the last state that is right, if a thief has signed
    /// some with the stolen key; else it is the newest one of the key.
    pub fn change_key(
        &self,
        list: Option<Sha256Hash>,
        code: &str,
        emergency: bool,
        last: Option<u64>,
    ) -> Result<NewKey> {
        self.change(list, code, emergency, last, LONG)
    }

    /// `long`: with more states than that the list is shortened as well. No later change can go back behind this one's last
    /// state, so each has to name an early one.
    fn change(
        &self,
        list: Option<Sha256Hash>,
        code: &str,
        emergency: bool,
        last: Option<u64>,
        long: u64,
    ) -> Result<NewKey> {
        let own = self.local::<Sha256Hash>("own.json")?;
        let list = list.map_or_else(|| self.own(), Ok)?;
        ensure!(
            own.is_none_or(|own| own == list),
            "another catalogue is kept here: use a library of its own for this one"
        );
        let code: RecoveryCode = code.trim().parse().map_err(|_| Error::msg("this is not a recovery code"))?;
        let (_, _, keys) = self.keys(&list)?;
        let recovery = HybridKeys::from_seed(DOMAIN, code.0);
        let epochs = keys.epochs();
        let at = epochs.iter().rposition(|epoch| epoch.recovery == recovery.verifying().id());
        let at = at.context("this is not a recovery code of this catalogue")?;
        let (epoch, newest) = (&epochs[at], at + 1 == epochs.len());
        let current = self.secrets.get(&epoch.key.id())?;
        if newest {
            ensure!(
                current.is_some() || emergency,
                "the catalogue's key is not on this device. Change it where it is, or, if it is lost, with --emergency"
            );
        } else {
            ensure!(
                current.is_some() && !epochs[at + 1].planned,
                "this recovery code is not in use any more: the key was changed with it"
            );
        }

        let mut known = self.known(&list)?;
        self.note_tip(&list, &mut known);
        let tip = known.tips.get(&epoch.key.id()).map(|(_, id)| *id);
        let last = match last {
            Some(number) => {
                let tip = tip.or(epoch.last).with_context(|| format!("there is no state {number}"))?;
                Some(self.state_before(&list, tip, number)?)
            }
            None => tip,
        };
        let (mut last, mut waiting) = (last, None);
        if let Some(right) = last {
            let right =
                taken(&self.folder, &right).context("the last state that counts with the key is damaged here")?;
            if right.state.number > long
                && let Some(first) = self.first_of_key(&right)?
            {
                let mut entries = right.entries.entries;
                // What is waiting already goes before.
                entries.extend(self.draft()?.into_iter().map(|entry| (entry.work, entry)));
                (last, waiting) = (Some(first), Some(entries.into_values().collect()));
            }
        }
        let (new, code) = (HybridKeys::generate(DOMAIN), RecoveryCode::generate());
        let next = HybridKeys::from_seed(DOMAIN, code.0);
        let pair = (new.verifying(), next.verifying());
        let signed = list::change_key(list, epoch, &recovery, current.as_ref(), pair, last, now_ms());
        let mut changes: Vec<Sha256Hash> = epochs[1..=at].iter().flat_map(|epoch| epoch.ids.clone()).collect();
        changes.push(signed.id());

        // Tried as a reader would, before anybody relies on it.
        let with = Changed { folder: &self.folder, signed: &signed };
        let named = keys.changes().into_iter().chain([signed.id()]);
        let (_, _, after) = keys_in(&with, &list, named, &known)?;
        ensure!(after.disputed.is_empty(), "two changes of key contradict each other; the list stands still");
        ensure!(
            after.newest().id == signed.id(),
            "somebody else's change of key has been followed here for 90 days and is final. Begin a new catalogue"
        );
        let last = last.or(epoch.last).filter(|last| *last != list);
        Ok(NewKey { code, list, planned: current.is_some(), keys: new, signed, changes, last, waiting })
    }

    /// Shortens a catalogue that has many states: a change of key names the first one of the key as the last that counts.
    /// All works wait for the next state then, which goes on from there. The states between are void.
    pub fn shorten(&self, code: &str) -> Result<NewKey> {
        let own = self.own()?;
        ensure!(
            self.open_ends(&own, &self.folder)?.is_empty(),
            "first settle what `nefo list` says about the catalogue"
        );
        let new = self.change(None, code, false, None, 0)?;
        ensure!(new.shortens(), "there is nothing to shorten");
        Ok(new)
    }

    /// The first state signed with the key of `head`, if that is an earlier one and its entries are here: readers go back to
    /// it.
    fn first_of_key(&self, head: &Head) -> Result<Option<Sha256Hash>> {
        let (mut first, mut next) = (head.id, head.state.previous);
        while next != head.state.list {
            let json = self.folder.signed(&next).map_err(Error::msg)?.with_context(|| format!("{next} is missing"))?;
            let (signed, state) = list::read::<State>(&json, &next)?;
            if signed.key() != head.signed.key() {
                break;
            }
            (first, next) = (next, state.previous);
        }
        Ok(Some(first).filter(|first| *first != head.id && taken(&self.folder, first).is_ok()))
    }

    /// The state with this number, going back from `tip`.
    fn state_before(&self, list: &Sha256Hash, tip: Sha256Hash, number: u64) -> Result<Sha256Hash> {
        let mut id = tip;
        while id != *list {
            let json = self.folder.signed(&id).map_err(Error::msg)?.with_context(|| format!("{id} is missing"))?;
            let state = list::read::<State>(&json, &id)?.1;
            if state.number == number {
                return Ok(id);
            }
            id = state.previous;
        }
        bail!("there is no state {number}")
    }

    /// Puts a new key to use. If this fails, nothing has changed, and the new recovery code is void.
    pub fn commit(&self, new: NewKey) -> Result<()> {
        // The key first: a key nothing names does no harm, a name without its key would.
        self.secrets.set(&new.keys)?;
        self.folder.put_signed(&new.signed)?;
        let founded = new.changes.is_empty();
        let mut known = self.known(&new.list)?;
        self.note_tip(&new.list, &mut known);
        if founded {
            self.folder.set_keys(&new.list, &new.changes)?;
            return self.set_local("own.json", &new.list);
        }
        if self.local::<Sha256Hash>("own.json")?.is_none() {
            self.set_local("own.json", &new.list)?;
        }
        self.set_known(&new.list, known)?;
        // Before the change: if it fails, they are in the newest state anyway.
        if let Some(waiting) = new.waiting {
            self.set_draft(new.list, waiting)?;
        }
        self.folder.set_keys(&new.list, &new.changes)?;
        // The change counts from here on. What follows is worked out again by the next command if it fails.
        if self.folder.state(&new.list).ok().flatten() != new.last {
            let _ = self.folder.set_state(&new.list, new.last.as_ref());
        }
        let _ = self.settle(&new.list, None);
        Ok(())
    }

    /// Notes which changes of key count, and the newest states. `keys` are those just seen together with another copy.
    fn settle(&self, list: &Sha256Hash, heard: Option<&Keys>) -> Result<()> {
        let mut known = self.known(list)?;
        let stands = self.note_tip(list, &mut known);
        match heard {
            Some(keys) => known.note(keys, stands, now_ms()),
            // `known` counts here, too: a change that was beaten is still remembered and must not be missed.
            None => known.note(&self.keys(list)?.2, stands, now_ms()),
        }
        self.set_known(list, known)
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
                let most = neforgeso_epub::MAX_BOOK as u64;
                ensure!(size <= most, "{name} has {} MiB; a book may have {}", size.div_ceil(1 << 20), most >> 20);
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
        entry.check().map_err(Error::msg)?;
        let added = Work::of(&entry);
        draft.retain(|entry| entry.work != work);
        draft.push(entry);
        self.set_draft(own, draft)?;
        books.retain(|_, (_, book)| !book.hints.is_empty());
        Ok(Added::Taken(added, books.into_iter().map(|(name, (_, book))| (name, book)).collect()))
    }

    /// Signs a new state with what was added since the last one. Before and after, everything is checked as a reader would.
    pub fn publish(&self) -> Result<(u64, usize)> {
        let signed = self.sign(false)?;
        Ok((signed.number, signed.works))
    }

    /// Joins the branches of a contradiction, such as a restored backup makes: signs a state with the works of all of them.
    pub fn resolve(&self) -> Result<Resolved> {
        self.sign(true)
    }

    fn sign(&self, resolve: bool) -> Result<Resolved> {
        const HEAL: &str = "the catalogue here is not in order. `nefo follow` with a good copy heals it";
        let own = self.own()?;
        let (founding, _, keys) = self.keys(&own)?;
        ensure!(keys.disputed.is_empty(), "two changes of key contradict each other; the list stands still");
        let open = self.open_ends(&own, &self.folder)?;
        let faulty = open.iter().all(|(_, notice)| *notice == Notice::Faulty);
        let open: Vec<Contradiction> = open.into_iter().map(|(one, _)| one).collect();
        let others: Vec<Sha256Hash> = open.iter().map(|one| one.other).collect();
        // What was joined before needs no second resolution, only the works it turned out to have.
        let led_to = led_to(&self.folder, &own);
        let (late, open): (Vec<_>, Vec<_>) = open.into_iter().partition(|one| led_to.contains(&one.other));
        ensure!(
            open.is_empty() || resolve || !faulty,
            "there is a newer state of the catalogue, and it breaks a rule. If somebody else signed it, change the key: `nefo \
             key change`. If it is yours, `nefo publish --resolve` repairs it"
        );
        ensure!(
            open.is_empty() || resolve,
            "two states of the catalogue contradict each other. If somebody else has the key, change it: `nefo key change`. If \
             both are yours, as after a restored backup, `nefo publish --resolve` joins them"
        );
        ensure!(!resolve || !open.is_empty(), "there is no contradiction here that could be resolved");
        let mut head = match self.folder.state(&own).context(HEAL)? {
            Some(tip) => follow::own(&self.folder, &keys, &tip).context(HEAL)?,
            None => None,
        };
        let known = self.known(&own)?;
        let tip = known.tips.get(&keys.newest().key.id());
        ensure!(tip.is_none_or(|(number, _)| head.as_ref().is_some_and(|head| head.state.number >= *number)), "{HEAL}");
        let stood = head.clone();
        let (mut branches, mut missing) = (Vec::new(), 0);
        if let Some(stood) = stood.as_ref().filter(|_| resolve) {
            let all: Vec<Sha256Hash> = [stood.id].into_iter().chain(open.iter().map(|one| one.other)).collect();
            branches =
                follow::ends(&self.folder, &keys, &all).context("a branch of the contradiction cannot be read")?;
            // The library may stand where the branches part. Then it goes on from one of them.
            if branches.iter().all(|(id, _)| *id != stood.id) {
                branches.sort_by_key(|(_, number)| std::cmp::Reverse(*number));
                let mut whole = branches.iter().find_map(|(id, _)| follow::head(&self.folder, &keys, id).ok());
                // The index or the parts of a state at fault may be of no use. Then the last good entries count, as new ones.
                if let Some((id, _)) = branches.first().filter(|_| whole.is_none() && faulty)
                    && let Some(json) = self.folder.signed(id).map_err(Error::msg)?
                {
                    let (signed, state) = list::read::<State>(&json, id)?;
                    whole = Some(Head { id: *id, signed, state, entries: Catalogue::default() });
                }
                head = Some(whole.context("nobody has the entries of any branch of the contradiction")?);
            }
        }
        let mut entries = head.as_ref().map(|head| head.entries.clone()).unwrap_or_default();
        if let Some(head) = head.as_ref() {
            branches.retain(|(id, _)| *id != head.id);
            // A state at fault that goes on from the own one may have lost works of it.
            let before = stood.as_ref().map(|stood| &stood.id).filter(|id| **id != head.id);
            let joined = branches.iter().map(|(id, _)| id).chain(late.iter().map(|one| &one.other));
            for id in joined.chain(before) {
                match taken(&self.folder, id) {
                    // What the own branch says of a work that stands in both is kept.
                    Ok(other) => {
                        for (work, entry) in other.entries.entries {
                            entries.entries.entry(work).or_insert(entry);
                        }
                    }
                    Err(_) => missing += 1,
                }
            }
        }
        entries.entries.extend(self.draft()?.into_iter().map(|entry| (entry.work, entry)));
        let new_key = head.as_ref().is_some_and(|head| *head.signed.key() != keys.newest().key.id());
        let same = head.as_ref().is_some_and(|head| {
            let mut renewed = entries.clone();
            renewed.renew(head.state.number + 1, Some(&head.entries));
            renewed == head.entries
        });
        ensure!(!entries.entries.is_empty(), "there is nothing to publish yet: `nefo add` takes works in");
        ensure!(new_key || resolve || !same, "there is nothing new to publish");
        let signer = self.secrets.get(&keys.newest().key.id())?;
        let signer = signer.context(
            "the catalogue's key is not on this device. If you did not change it yourself, somebody has your recovery code: \
             `nefo key change` with your own code makes a new key that beats theirs",
        )?;
        // One state joins at most 100 ends, the one it goes on from among them.
        let mut several: Vec<_> = branches.chunks(ENDS_MOST - 1).collect();
        if several.is_empty() {
            several.push(&[]);
        }
        for some in several {
            let published = list::publish(&signer, &keys, &founding, head.as_ref(), some, entries.clone(), now_ms());
            for bytes in published.parts.parts.iter().chain([&published.parts.index]) {
                self.folder.put_bytes(bytes)?;
            }
            self.folder.put_signed(&published.signed)?;
            entries = published.head.entries.clone();
            head = Some(published.head);
        }
        let head = head.expect("a state was just signed");
        let followed = follow::follow(&self.folder, &keys, stood.as_ref(), &others, &head.id, now_ms());
        if let Err(follow::Refused::TooMany(_)) = followed {
            bail!(
                "a catalogue can have {STATES_MOST} states, and this one is full. `nefo key shorten` makes \
                 room: it changes the key, and the next state goes on from the first one with all works"
            );
        }
        let followed = followed.context("readers would refuse this state")?;
        let Outcome::Taken { passed: None, apart: None, unchecked, .. } = followed.outcome else {
            bail!("readers would not take this state");
        };
        self.folder.set_keys(&own, &keys.changes())?;
        self.folder.set_state(&own, Some(&head.id))?;
        self.settle(&own, None)?;
        self.remember_unchecked(&own, &unchecked)?;
        self.compare_late(&self.folder, &own)?;
        self.set_draft(own, Vec::new())?;
        let (number, works) = (head.state.number, head.entries.entries.len());
        Ok(Resolved { number, works, missing })
    }

    /// The catalogues in the library, and the works waiting to be published.
    pub fn list(&self) -> Result<(Vec<Listed>, Vec<Entry>)> {
        let own: Option<Sha256Hash> = self.local("own.json")?;
        let mut listed = Vec::new();
        for list in self.folder.lists()? {
            let mut one = Listed {
                list,
                name: String::new(),
                own: own == Some(list),
                state: None,
                entries: Vec::new(),
                notices: Vec::new(),
                disputed: BTreeSet::new(),
                wrong: None,
            };
            let mut look = || -> Result<()> {
                let (_, name, keys) = self.keys(&list)?;
                one.name = name;
                let (open, mut notices): (Vec<_>, Vec<_>) = self.open_ends(&list, &self.folder)?.into_iter().unzip();
                let known = self.known(&list)?;
                if !keys.disputed.is_empty() {
                    notices.push(Notice::Keys);
                }
                if !known.unchecked.is_empty() && !notices.contains(&Notice::Lacking) {
                    notices.push(Notice::Unchecked);
                }
                // One that was beaten when it was heard of may count by now.
                let counting = keys.changes();
                if known.passed_over.iter().any(|change| !counting.contains(change)) {
                    notices.push(Notice::KeyNotFollowed);
                }
                // Each once, however many branches there are.
                for notice in notices {
                    if !one.notices.contains(&notice) {
                        one.notices.push(notice);
                    }
                }
                if let Some(head) = self.head(&list)? {
                    one.disputed = self.disputed(&head, &open);
                    one.state = Some((head.state.number, head.signed.event().time.wall_ms));
                    one.entries = head.entries.entries.into_values().collect();
                }
                Ok(())
            };
            if let Err(e) = look() {
                one.wrong = Some(format!("{e:#}"));
            }
            listed.push(one);
        }
        Ok((listed, self.draft()?))
    }

    /// Reads everything in the library, or in a copy, and compares every hash.
    pub fn check(&self, copy: Option<&Path>) -> Result<(Vec<Checked>, Works)> {
        let folder = copy.map_or_else(|| Ok(self.folder.clone()), Folder::open)?;
        let mut checked = Vec::new();
        for list in folder.lists()? {
            let known = if copy.is_none() { self.known(&list)? } else { Known::default() };
            checked.push(check_list(&folder, &list, &known));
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
            reports.push(self.copy_one(&copy, &list).unwrap_or_else(|e| self.failed(&list, &e)));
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
                let read = copy.keys(&list).map_err(Error::from);
                let read = read.and_then(|named| keys_in(&copy, &list, named, &Known::default()));
                unknown.push((list, read.map(|(_, name, _)| name)));
                continue;
            }
            reports.push(match self.follow_one(&copy, &list) {
                Ok(report) => report,
                Err(e) => self.failed(&list, &e),
            });
        }
        Ok((reports, unknown))
    }

    /// What is said of a catalogue that could not be brought over. The others go on.
    fn failed(&self, list: &Sha256Hash, why: &Error) -> Report {
        Report {
            list: *list,
            name: self.keys(list).map(|(_, name, _)| name).unwrap_or_default(),
            state: None,
            became: Became::Refused(format!("{why:#}")),
            taken_back: false,
            works: Works::default(),
            notes: Vec::new(),
            unchecked: Vec::new(),
        }
    }

    fn copy_one(&self, copy: &Folder, list: &Sha256Hash) -> Result<Report> {
        let theirs = copy.state(list).ok().flatten();
        let known = self.known(list)?;
        let (report, keys) = transfer(&self.folder, copy, list, Target::Copy, &[], &known, now_ms())?;
        if let (Became::Contradiction { shared, .. }, Some(other)) = (&report.became, theirs) {
            self.keep(copy, list, &[other], &known)?;
            self.remember(list, vec![Contradiction { list: *list, other, shared: *shared }])?;
        }
        self.hear_of_branches(copy, list)?;
        self.hand_on_branches(copy, list)?;
        // A copy that had the catalogue before may have known of another change of key.
        if theirs.is_some() && keys.disputed.is_empty() && matches!(report.became, Became::Newer(_) | Became::Same) {
            // What is remembered has to be here, or nothing could be done without that copy any more.
            keep_changes(copy, &self.folder, &keys)?;
            self.settle(list, Some(&keys))?;
        }
        Ok(report)
    }

    fn follow_one(&self, copy: &Folder, list: &Sha256Hash) -> Result<Report> {
        let open = self.contradictions(list, copy)?;
        let mut others: BTreeSet<Sha256Hash> = open.iter().map(|one| one.other).collect();
        let mut known = self.known(list)?;
        // Whoever has the catalogue takes neither of two branches the copy itself knows of. Whoever has nothing yet takes one.
        if self.folder.state(list)?.is_some() {
            let there = led_to(copy, list);
            let mut named: BTreeSet<Sha256Hash> =
                copy.branches(list).into_iter().filter(|end| !there.contains(end)).collect();
            others.extend(parted(&self.folder, copy, list, named.iter().copied().collect(), &known));
            // Before the branches part, it takes what all of them go on from.
            named.extend(self.in_mind(list)?.iter().map(|one| one.other));
            named.extend(copy.state(list)?);
            let named = self.told_by(copy, list, named, &known)?;
            let named = Vec::from_iter(named);
            others.extend(parted(copy, &self.folder, list, named.clone(), &known));
            if !others.is_empty() {
                let ends = Vec::from_iter(others.iter().copied());
                others.extend(answering(copy, &self.folder, list, &ends, &named, &known));
            }
        }
        let others: Vec<Sha256Hash> = others.into_iter().collect();
        self.note_tip(list, &mut known);
        self.set_known(list, known.clone())?;
        let (mut report, keys) = transfer(copy, &self.folder, list, Target::Own, &others, &known, now_ms())?;
        let mut known = self.known(list)?;
        known.pass_over(&keys);
        self.set_known(list, known)?;
        let tip = copy.state(list)?;
        // An end that was joined before can be the newest state there, and turn out to have a work the own one lacks.
        let late = report.became == Became::Behind;
        if let Some(first) = open.iter().find(|one| late || Some(one.other) != tip)
            && !matches!(report.became, Became::Newer(_) | Became::Contradiction { .. })
        {
            if let Became::Refused(why) = report.became {
                report.notes.push(why);
            }
            report.became = Became::Contradiction { other: first.other, shared: first.shared };
        }
        match report.became {
            Became::Newer(_) | Became::Same => self.settle(list, Some(&keys))?,
            Became::Behind => self.settle(list, None)?,
            Became::Unfinished | Became::Refused(_) | Became::Contradiction { .. } => {}
        }
        self.remember_unchecked(list, &report.unchecked)?;
        self.hear_of_branches(copy, list)?;
        let own = self.local::<Sha256Hash>("own.json")? == Some(*list);
        if own && matches!(self.secrets.get(&keys.newest().key.id()), Ok(None)) {
            report.notes.push(
                "THE KEY OF YOUR CATALOGUE WAS CHANGED, AND NOT ON THIS DEVICE. If it was not you, somebody has your recovery \
                 code. `nefo key change` with your own code makes a new key that beats theirs – but only soon: after 90 days \
                 readers do not go back any more"
                    .into(),
            );
        }
        Ok(report)
    }
}

/// Those of `ends` that contradict the state of a list in `to`.
fn parted(from: &Folder, to: &Folder, list: &Sha256Hash, ends: Vec<Sha256Hash>, known: &Known) -> Vec<Sha256Hash> {
    let found = relations(from, to, list, &ends, known, now_ms());
    let parted = |found: &Relation| matches!(found, Relation::Contradict(_));
    ends.into_iter().zip(found).filter(|(_, found)| parted(found)).map(|(end, _)| end).collect()
}

/// The folder, and a change of key that is not in it yet.
struct Changed<'a> {
    folder: &'a Folder,
    signed: &'a Signed,
}

impl Source for Changed<'_> {
    fn signed(&self, id: &Sha256Hash) -> Result<Option<Vec<u8>>, String> {
        if *id == self.signed.id() { Ok(Some(self.signed.to_canonical())) } else { self.folder.signed(id) }
    }

    fn bytes(&self, hash: &Sha256Hash) -> Result<Option<Vec<u8>>, String> {
        self.folder.bytes(hash)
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

fn check_list(folder: &Folder, list: &Sha256Hash, known: &Known) -> Checked {
    let mut checked = Checked { list: *list, name: String::new(), state: None, wrong: None, works: Works::default() };
    let mut look = || -> Result<()> {
        let (_, name, keys) = keys_in(folder, list, folder.keys(list)?, known)?;
        checked.name = name;
        let Some(tip) = folder.state(list)? else {
            return Err(Error::msg("no state: nothing is published yet, or a copy did not get to its end"));
        };
        // From the start, so that every state is read.
        let followed = follow::follow(folder, &keys, None, &[], &tip, now_ms())?;
        let Outcome::Taken { head, passed, unchecked, .. } = followed.outcome else {
            return Err(Error::msg("a change of key made the state void"));
        };
        checked.state = Some((head.state.number, head.signed.event().time.wall_ms));
        check_works(folder, head.entries.entries.values(), &mut checked.works);
        // Whoever has to go back to one of these needs its entries.
        for last in keys.epochs().iter().filter_map(|epoch| epoch.last).filter(|last| last != list) {
            taken(folder, &last).context("a state that a change of key names")?;
        }
        if let Some(why) = passed {
            return Err(Error::msg(format!("the newest state breaks a rule: {why}")));
        }
        ensure!(unchecked.is_empty(), "the entries of a branch are missing that was joined: {}", unchecked[0]);
        ensure!(keys.missing.is_empty(), "a change of key is missing or damaged: {}", keys.missing[0]);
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
