// SPDX-License-Identifier: AGPL-3.0-or-later
//! Bringing a catalogue and its works from one folder to another: the same for reading a stick and for writing one.

use std::collections::BTreeSet;

use kernoid_core::Sha256Hash;
use kernoid_crypt::{pq::HybridVerifyingKey, signed::Signed};
use kernoid_runtime::error::{Context, Result};
use neforgeso_core::{
    DOMAIN, Source,
    catalogue::Entry,
    follow::{Head, Outcome, Refused, follow, taken},
    keys::Keys,
    list::{Founding, KeyChange, Kind, State, read},
};
use neforgeso_store::{Condition, Folder};

/// What became of a catalogue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Became {
    /// It went on to a newer state, from the one with this number.
    Newer(Option<u64>),
    /// Both had the same state.
    Same,
    /// The source has an older state: the target keeps its own.
    Behind,
    /// Two states contradict each other: nothing was taken.
    Contradiction { other: Sha256Hash, shared: Option<Sha256Hash> },
    /// The source has no state of it: nothing is published yet, or a copy did not get to its end.
    Unfinished,
    /// The source's state breaks a rule: nothing was taken.
    Refused(String),
}

/// What became of the works of a catalogue in the target.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Works {
    /// How many are whole now.
    pub whole: usize,
    /// How many of them were brought by this.
    pub brought: usize,
    /// Those that were damaged in the target, and are whole again.
    pub repaired: Vec<Work>,
    /// Those that are not whole.
    pub lacking: Vec<(Work, Condition)>,
}

/// A work, as people know it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Work {
    pub id: Sha256Hash,
    pub title: String,
}

impl Work {
    pub(crate) fn of(entry: &Entry) -> Self {
        Work { id: entry.work, title: entry.title.clone() }
    }
}

/// A catalogue after a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub list: Sha256Hash,
    pub name: String,
    /// The number and the time (Unix, milliseconds) of the state the target has now.
    pub state: Option<(u64, u64)>,
    pub became: Became,
    /// A change of key made states the target had taken void.
    pub taken_back: bool,
    pub works: Works,
}

/// The target's objects, and the source's where the target has none or a damaged one.
struct Both<'a> {
    to: &'a Folder,
    from: &'a Folder,
    /// The keys of the list, once they are known.
    keys: Vec<HybridVerifyingKey>,
}

impl<'a> Both<'a> {
    fn new(to: &'a Folder, from: &'a Folder) -> Self {
        Both { to, from, keys: Vec::new() }
    }

    fn knowing(mut self, keys: &Keys) -> Self {
        self.keys = keys.epochs().iter().map(|epoch| epoch.key.clone()).collect();
        self
    }

    /// Whether this is the object with this id and its signature is whole. The id alone does not tell: it covers what is
    /// signed, not the signature.
    fn whole(&self, json: &[u8], id: &Sha256Hash) -> bool {
        let key = |signed: &Signed| match signed.event().kind.as_str() {
            Founding::KIND => signed.event().payload::<Founding>().ok().map(|it| HybridVerifyingKey(it.key.0)),
            KeyChange::KIND => signed.event().payload::<KeyChange>().ok().map(|it| HybridVerifyingKey(it.signer.0)),
            _ => self.keys.iter().find(|key| key.id() == *signed.key()).cloned(),
        };
        Signed::read(json).is_ok_and(|signed| {
            signed.id() == *id && key(&signed).is_some_and(|key| signed.verify(DOMAIN, &key).is_ok())
        })
    }
}

impl Source for Both<'_> {
    fn signed(&self, id: &Sha256Hash) -> Result<Option<Vec<u8>>, String> {
        let own = self.to.signed(id);
        if let Ok(Some(json)) = &own
            && self.whole(json, id)
        {
            return own;
        }
        match self.from.signed(id) {
            Ok(Some(json)) => Ok(Some(json)),
            theirs => {
                if matches!(own, Ok(Some(_))) {
                    own
                } else {
                    theirs
                }
            }
        }
    }

    fn bytes(&self, hash: &Sha256Hash) -> Result<Option<Vec<u8>>, String> {
        match self.to.bytes(hash) {
            Ok(Some(bytes)) => Ok(Some(bytes)),
            _ => self.from.bytes(hash),
        }
    }
}

/// The ids of a state and all before it, the newest first. They were checked before.
fn history(source: &impl Source, list: &Sha256Hash, tip: &Sha256Hash) -> Result<Vec<Signed>> {
    let mut chain = Vec::new();
    let mut id = *tip;
    while id != *list {
        let (signed, state) = object::<State>(source, &id)?;
        id = state.previous;
        chain.push(signed);
    }
    Ok(chain)
}

fn object<T: Kind>(source: &impl Source, id: &Sha256Hash) -> Result<(Signed, T)> {
    let json = source.signed(id).map_err(kernoid_runtime::error::Error::msg)?;
    Ok(read(&json.with_context(|| format!("{id} is missing"))?, id)?)
}

/// Copies the index and the parts of a state.
fn content(source: &impl Source, to: &Folder, state: &State) -> Result<()> {
    let get = |hash: &Sha256Hash| -> Result<Vec<u8>> {
        let bytes = source.bytes(hash).map_err(kernoid_runtime::error::Error::msg)?;
        bytes.with_context(|| format!("{hash} is missing"))
    };
    let index = get(&state.index)?;
    for part in serde_json::from_slice::<Vec<Sha256Hash>>(&index)? {
        to.put_bytes(&get(&part)?)?;
    }
    to.put_bytes(&index)?;
    Ok(())
}

/// Reads the keys of a list from what both folders know.
fn keys_of(source: &impl Source, list: &Sha256Hash, folders: &[&Folder]) -> Result<(Signed, String, Keys)> {
    let mut changes = BTreeSet::new();
    for folder in folders {
        changes.extend(folder.keys(list)?);
    }
    keys_with(source, list, changes)
}

fn keys_with(source: &impl Source, list: &Sha256Hash, changes: BTreeSet<Sha256Hash>) -> Result<(Signed, String, Keys)> {
    let (founding, record, keys) = Keys::read(source, list, &changes.into_iter().collect::<Vec<_>>())?;
    Ok((founding, record.name, keys))
}

/// The founding record, the name and the keys of a list in one folder.
pub(crate) fn keys_in(folder: &Folder, list: &Sha256Hash) -> Result<(Signed, String, Keys)> {
    keys_of(folder, list, &[folder])
}

/// Whether the state of a list in `to` and the state `other` still contradict each other, with all changes of key both
/// folders know.
pub(crate) fn still_contradict(from: &Folder, to: &Folder, list: &Sha256Hash, other: &Sha256Hash, now_ms: u64) -> bool {
    let both = Both::new(to, from);
    let look = || -> Result<bool> {
        let (_, _, keys) = keys_of(&both, list, &[to, from])?;
        let both = Both::new(to, from).knowing(&keys);
        let Some(mine) = to.state(list)? else { return Ok(false) };
        let followed = follow(&both, &keys, Some(&taken(&both, &mine)?), other, now_ms)?;
        Ok(matches!(followed.outcome, Outcome::Contradiction { .. }))
    };
    // What cannot be told stays a contradiction.
    look().unwrap_or(true)
}

/// Keeps the branch that ends with `tip`, so that it can be shown and handed on.
pub(crate) fn keep_branch(from: &Folder, to: &Folder, list: &Sha256Hash, tip: &Sha256Hash) -> Result<()> {
    let both = Both::new(to, from);
    let keys = keys_of(&both, list, &[to, from])?.2;
    let both = both.knowing(&keys);
    for signed in history(&both, list, tip)? {
        to.put_signed(&signed)?;
    }
    Ok(())
}

/// How careful the target is with what it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Target {
    /// The own library: if its own state cannot be read, nothing is taken. Else an old state could be passed off as new.
    Own,
    /// A copy: what cannot be read there is written anew.
    Copy,
}

/// Brings the catalogue `list` and its works from one folder to the other. An error leaves the target as it was, but
/// for works and objects it may have more of; nothing names them yet.
pub(crate) fn transfer(from: &Folder, to: &Folder, list: &Sha256Hash, target: Target, now_ms: u64) -> Result<Report> {
    let both = Both::new(to, from);
    let mut changes = BTreeSet::from_iter(from.keys(list)?);
    match to.keys(list) {
        Ok(known) => changes.extend(known),
        Err(_) if target == Target::Copy => {}
        Err(e) => return Err(e.into()),
    }
    let (founding, name, keys) = keys_with(&both, list, changes)?;
    let both = both.knowing(&keys);
    let mine = match to.state(list) {
        Ok(None) => None,
        Ok(Some(id)) => match taken(&both, &id) {
            Ok(head) => Some(head),
            Err(_) if target == Target::Copy => None,
            Err(e) => return Err(e).context("the own copy of the catalogue is damaged"),
        },
        Err(_) if target == Target::Copy => None,
        Err(e) => return Err(e.into()),
    };
    let report = |head: Option<&Head>, became, taken_back, works| Report {
        list: *list,
        name: name.clone(),
        state: head.map(|head| (head.state.number, head.signed.event().time.wall_ms)),
        became,
        taken_back,
        works,
    };
    let counting = keys.epochs()[1..].iter().map(|epoch| epoch.id).chain(keys.disputed.iter().copied());
    let changes: Vec<Sha256Hash> = counting.collect();
    let keep_keys = || -> Result<()> {
        to.put_signed(&founding)?;
        for id in &changes {
            to.put_signed(&object::<KeyChange>(&both, id)?.0)?;
        }
        Ok(to.set_keys(list, &changes)?)
    };
    let Some(tip) = from.state(list)? else {
        return Ok(report(mine.as_ref(), Became::Unfinished, false, Works::default()));
    };
    let followed = match follow(&both, &keys, mine.as_ref(), &tip, now_ms) {
        Ok(followed) => followed,
        Err(why) => {
            // That two changes of key contradict each other is worth knowing wherever the copy is taken next.
            if why == Refused::KeysDisputed {
                keep_keys()?;
            }
            return Ok(report(mine.as_ref(), Became::Refused(why.to_string()), false, Works::default()));
        }
    };
    let taken_back = followed.back.is_some();
    let base = followed.back.map_or(mine, |back| back.map(|head| *head));
    let (head, became) = match followed.outcome {
        Outcome::Taken { head, .. } => (Some(*head), Became::Newer(base.map(|base| base.state.number))),
        Outcome::Same => (base, Became::Same),
        Outcome::Behind => (base, Became::Behind),
        Outcome::Contradiction { other, shared } => (base, Became::Contradiction { other, shared }),
    };

    // Works first, then what lists them, and last what names the state: whoever is interrupted has the old state.
    let mut works = Works::default();
    if !matches!(became, Became::Contradiction { .. })
        && let Some(head) = &head
    {
        for entry in head.entries.entries.values() {
            bring(from, to, entry, &mut works)?;
        }
    }
    if let Some(head) = &head {
        content(&both, to, &head.state)?;
        for signed in history(&both, list, &head.id)? {
            to.put_signed(&signed)?;
        }
        // Whoever took states a change of key makes void goes back to the one it names, and needs its entries.
        for last in keys.epochs().iter().filter_map(|epoch| epoch.last).filter(|last| last != list) {
            if let Ok((_, state)) = object::<State>(&both, &last) {
                let _ = content(&both, to, &state);
            }
        }
    }
    keep_keys()?;
    to.set_state(list, head.as_ref().map(|head| &head.id))?;
    Ok(report(head.as_ref(), became, taken_back, works))
}

/// How a work is found in a folder: everything is read.
pub(crate) fn condition(folder: &Folder, entry: &Entry) -> Condition {
    match folder.manifest(&entry.work) {
        Err(condition) => condition,
        // A work of another size than the catalogue says is treated like a missing one.
        Ok((manifest, bytes)) if manifest.total(bytes.len()) != Some(entry.size) => Condition::Missing,
        Ok((manifest, _)) => {
            // Damaged says more than missing: part of the work is there.
            let mut files: Vec<_> = manifest.files.iter().map(|file| folder.check_file(file)).collect();
            files.sort();
            match (files.first(), files.last()) {
                (Some(Condition::Whole), Some(Condition::Whole)) => Condition::Whole,
                (_, Some(Condition::Missing)) if !files.contains(&Condition::Whole) => Condition::Missing,
                _ => Condition::Damaged,
            }
        }
    }
}

/// Brings a work, or the files of it that are not whole in the target.
fn bring(from: &Folder, to: &Folder, entry: &Entry, works: &mut Works) -> Result<()> {
    let before = condition(to, entry);
    if before != Condition::Whole {
        if let Ok((manifest, bytes)) = to.manifest(&entry.work).or_else(|_| from.manifest(&entry.work))
            && manifest.total(bytes.len()) == Some(entry.size)
        {
            for file in &manifest.files {
                if to.check_file(file) != Condition::Whole {
                    to.copy_file(from, file)?;
                }
            }
            to.put_bytes(&bytes)?;
        }
        let after = condition(to, entry);
        if after != Condition::Whole {
            works.lacking.push((Work::of(entry), after));
            return Ok(());
        }
        works.brought += 1;
        if before == Condition::Damaged {
            works.repaired.push(Work::of(entry));
        }
    }
    works.whole += 1;
    Ok(())
}
