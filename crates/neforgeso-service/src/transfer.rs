// SPDX-License-Identifier: AGPL-3.0-or-later
//! Bringing a catalogue and its works from one folder to another: the same for reading a stick and for writing one.

use std::collections::BTreeSet;

use kernoid_core::Sha256Hash;
use kernoid_crypt::{pq::HybridVerifyingKey, signed::Signed};
use kernoid_runtime::{
    bail,
    error::{Context, Error, Result},
};
use neforgeso_core::{
    DOMAIN, Source,
    catalogue::Entry,
    follow::{self, Followed, Head, Outcome, Refused, follow, follow_each, taken},
    keys::Keys,
    list::{Founding, KeyChange, Kind, STATES_MOST, State, read},
};
use neforgeso_store::{Condition, Folder};

use crate::known::Known;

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
    /// What else whoever runs the program should know.
    pub notes: Vec<String>,
    /// Ends of branches that the state taken settles, but whose entries nobody had.
    pub(crate) unchecked: Vec<Sha256Hash>,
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

/// A state and all it leads to, also through the branches of a contradiction it resolved, but for what is in `known`. They
/// were checked before. What `previous` leads to has to be there; the end of a joined branch, and what is before it, may be
/// missing, as for whoever went back after a change of key. Whether a state may be taken without it was decided before.
fn history(
    source: &impl Source,
    list: &Sha256Hash,
    tip: &Sha256Hash,
    known: &BTreeSet<Sha256Hash>,
) -> Result<Vec<(Signed, State)>> {
    let (mut found, mut seen, mut open) = (Vec::new(), BTreeSet::new(), Vec::new());
    let mut next = Some((*tip, true));
    while let Some((id, needed)) = next {
        if id != *list && !known.contains(&id) && seen.insert(id) {
            match object::<State>(source, &id) {
                Ok((signed, state)) => {
                    // The own line comes first, so that nothing of it is taken for a part of a branch.
                    open.extend(
                        state.resumes.iter().flatten().filter(|end| **end != state.previous).map(|end| (*end, false)),
                    );
                    next = Some((state.previous, needed));
                    found.push((signed, state));
                    continue;
                }
                Err(why) if needed => return Err(why),
                Err(_) => {}
            }
        }
        next = open.pop();
    }
    Ok(found)
}

/// How many states that one of these leads to are not among them: ends of joined branches, or what is before those.
fn lost(list: &Sha256Hash, history: &[(Signed, State)]) -> usize {
    let there: BTreeSet<Sha256Hash> = history.iter().map(|(signed, _)| signed.id()).chain([*list]).collect();
    let named = history.iter().flat_map(|(_, state)| state.resumes.iter().flatten().chain([&state.previous]));
    named.filter(|id| !there.contains(id)).collect::<BTreeSet<_>>().len()
}

fn object<T: Kind>(source: &impl Source, id: &Sha256Hash) -> Result<(Signed, T)> {
    let json = source.signed(id).map_err(Error::msg)?;
    Ok(read(&json.with_context(|| format!("{id} is missing"))?, id)?)
}

/// Copies the index and the parts of a state.
fn content(source: &impl Source, to: &Folder, state: &State) -> Result<()> {
    let get = |hash: &Sha256Hash| -> Result<Vec<u8>> {
        let bytes = source.bytes(hash).map_err(Error::msg)?;
        bytes.with_context(|| format!("{hash} is missing"))
    };
    let index = get(&state.index)?;
    for part in serde_json::from_slice::<Vec<Sha256Hash>>(&index)? {
        to.put_bytes(&get(&part)?)?;
    }
    to.put_bytes(&index)?;
    Ok(())
}

/// The founding record, the name and the keys of a list, from the changes these folders name. `known` is what this device
/// remembers: it counts, too, and has to be there. Names that lead to nothing are passed over.
pub(crate) fn keys_in(
    source: &impl Source,
    list: &Sha256Hash,
    named: impl IntoIterator<Item = Sha256Hash>,
    known: &Known,
) -> Result<(Signed, String, Keys)> {
    let changes = BTreeSet::from_iter(named.into_iter().chain(known.changes.keys().copied()));
    let changes: Vec<_> = changes.into_iter().collect();
    let (founding, record, keys) = Keys::read(source, list, &changes, &known.finals())?;
    if let Some(gone) = keys.missing.iter().find(|id| known.changes.contains_key(id)) {
        bail!("the change of key {gone} is missing or damaged. `nefo follow` with a good copy brings it back");
    }
    Ok((founding, record.name, keys))
}

/// How the state of a list in `to` and another branch stand to each other, with all changes of key both folders know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Relation {
    /// They contradict each other; the last state both have.
    Contradict(Option<Sha256Hash>),
    /// They do not, or no more.
    Agree,
    /// The branch goes on from the own state, but breaks a rule. It counts all the same: until a state repairs it, the list
    /// stands still (protocol, 4.3).
    Faulty,
    /// It cannot be told, because something is missing or damaged.
    Unclear,
}

/// The ends of the branches that states in `from` tell of, also those that one with a fault of the chain was to join.
pub(crate) fn told_by(
    from: &Folder,
    to: &Folder,
    list: &Sha256Hash,
    states: BTreeSet<Sha256Hash>,
    known: &Known,
) -> BTreeSet<Sha256Hash> {
    let named = [to, from].into_iter().flat_map(|folder| folder.keys(list).unwrap_or_default());
    let Ok((_, _, keys)) = keys_in(&Both::new(to, from), list, named, known) else { return states };
    let both = Both::new(to, from).knowing(&keys);
    match to.state(list).ok().flatten().and_then(|id| taken(&both, &id).ok()) {
        Some(mine) => follow::told_by(&both, &keys, &mine, &states),
        None => states,
    }
}

pub(crate) fn relation(
    from: &Folder,
    to: &Folder,
    list: &Sha256Hash,
    other: &Sha256Hash,
    known: &Known,
    now_ms: u64,
) -> Relation {
    relations(from, to, list, &[*other], known, now_ms)[0]
}

/// Those of `all` that lead to one of `ends` or settle it.
pub(crate) fn answering(
    from: &Folder,
    to: &Folder,
    list: &Sha256Hash,
    ends: &[Sha256Hash],
    all: &[Sha256Hash],
    known: &Known,
) -> Vec<Sha256Hash> {
    let named = [to, from].into_iter().flat_map(|folder| folder.keys(list).unwrap_or_default());
    let Ok((_, _, keys)) = keys_in(&Both::new(to, from), list, named, known) else { return Vec::new() };
    follow::answering(&Both::new(to, from).knowing(&keys), &keys, ends, all)
}

/// The same for the branches that end with `others`, in their order.
pub(crate) fn relations(
    from: &Folder,
    to: &Folder,
    list: &Sha256Hash,
    others: &[Sha256Hash],
    known: &Known,
    now_ms: u64,
) -> Vec<Relation> {
    if others.is_empty() {
        return Vec::new();
    }
    let look = || -> Result<Vec<Relation>> {
        let named = [to, from].into_iter().flat_map(|folder| folder.keys(list).unwrap_or_default());
        let (_, _, keys) = keys_in(&Both::new(to, from), list, named, known)?;
        let both = Both::new(to, from).knowing(&keys);
        let Some(mine) = to.state(list)? else { return Ok(vec![Relation::Agree; others.len()]) };
        let followed = follow_each(&both, &keys, &taken(&both, &mine)?, others, now_ms);
        Ok(Vec::from_iter(followed.into_iter().map(|followed| match followed {
            Ok(Followed { outcome: Outcome::Contradiction { shared, .. }, .. }) => Relation::Contradict(shared),
            // A state that does not count contradicts nothing.
            Ok(Followed { outcome: Outcome::Taken { passed: Some(why), .. }, .. }) if why.breaks_a_rule() => {
                Relation::Faulty
            }
            Err(why) if why.in_the_chain() => Relation::Agree,
            Err(why) if why.breaks_a_rule() => Relation::Faulty,
            Ok(_) => Relation::Agree,
            Err(_) => Relation::Unclear,
        })))
    };
    look().unwrap_or_else(|_| vec![Relation::Unclear; others.len()])
}

/// Keeps the branches that end with `tips`, so that they can be shown, compared and handed on.
pub(crate) fn keep_branches(
    from: &Folder,
    to: &Folder,
    list: &Sha256Hash,
    tips: &[Sha256Hash],
    known: &Known,
) -> Result<()> {
    if tips.is_empty() {
        return Ok(());
    }
    let named = [to, from].into_iter().flat_map(|folder| folder.keys(list).unwrap_or_default());
    let keys = keys_in(&Both::new(to, from), list, named, known)?.2;
    let both = Both::new(to, from).knowing(&keys);
    let own = led_to(to, list);
    for tip in tips {
        // What the target's own state leads to is there already.
        let branch = history(&both, list, tip, &own)?;
        for (_, state) in branch.iter().filter(|(_, state)| own.contains(&state.previous)) {
            let _ = content(&both, to, &object::<State>(&both, &state.previous)?.1);
        }
        forks_too(&both, to, list, &branch);
        for (at, (signed, state)) in branch.iter().enumerate() {
            to.put_signed(signed)?;
            // Entries that nobody has any more are missed when they are needed.
            if at == 0 || state.resumes.is_some() {
                let _ = entries_too(&both, to, list, state);
            }
        }
    }
    Ok(())
}

/// Of ends that were joined without their entries: those whose entries `from` or `to` has now, with how many works of theirs
/// the state of the list in `to` lacks, and with the last state both lead to. One that does not count any more lacks none.
pub(crate) fn turned_up(
    from: &Folder,
    to: &Folder,
    list: &Sha256Hash,
    ends: &[Sha256Hash],
    known: &Known,
) -> Result<Vec<(Sha256Hash, usize, Option<Sha256Hash>)>> {
    if ends.is_empty() {
        return Ok(Vec::new());
    }
    let named = [to, from].into_iter().flat_map(|folder| folder.keys(list).unwrap_or_default());
    let keys = keys_in(&Both::new(to, from), list, named, known)?.2;
    let both = Both::new(to, from).knowing(&keys);
    let Some(mine) = to.state(list)? else { return Ok(Vec::new()) };
    let (mine, own) = (taken(&both, &mine)?, led_by(&both, list, &mine)?);
    let mut found = Vec::new();
    for end in ends {
        if object::<State>(&both, end).is_ok() && keys.disputed.is_empty() && !follow::stands(&both, &keys, end) {
            found.push((*end, 0, None));
        } else if let Ok(there) = taken(&both, end) {
            let shared = led_by(&both, list, end)?.into_iter().find(|id| own.contains(id));
            found.push((*end, there.entries.without(&mine.entries).count(), shared));
        }
    }
    Ok(found)
}

/// The states that `tip` leads to by `previous`, the newest first.
fn led_by(source: &impl Source, list: &Sha256Hash, tip: &Sha256Hash) -> Result<Vec<Sha256Hash>> {
    let (mut line, mut next) = (Vec::new(), *tip);
    while next != *list {
        line.push(next);
        next = object::<State>(source, &next)?.1.previous;
    }
    Ok(line)
}

/// Whether `tip` leads to `before` by `previous`, or to the founding record if that is none.
fn goes_on(source: &impl Source, list: &Sha256Hash, tip: &Sha256Hash, before: Option<&Head>) -> bool {
    led_by(source, list, tip)
        .is_ok_and(|line| before.is_none_or(|before| before.id != *tip && line.contains(&before.id)))
}

/// The ends of the branches that a state says it joins.
pub(crate) fn joined(folder: &Folder, state: &Sha256Hash) -> Vec<Sha256Hash> {
    object::<State>(folder, state).ok().and_then(|(_, state)| state.resumes).unwrap_or_default()
}

/// Whether `state` or one before it, back to one of `own`, joins branches.
pub(crate) fn joins(folder: &Folder, list: &Sha256Hash, state: &Sha256Hash, own: &BTreeSet<Sha256Hash>) -> bool {
    let mut next = *state;
    while next != *list && !own.contains(&next) {
        let Ok((_, state)) = object::<State>(folder, &next) else { return false };
        if state.resumes.is_some() {
            return true;
        }
        next = state.previous;
    }
    false
}

/// Those of `ends` that a later one of them leads to, as far as this folder has the states between.
pub(crate) fn passed_by(folder: &Folder, list: &Sha256Hash, ends: &[Sha256Hash]) -> BTreeSet<Sha256Hash> {
    let (mut seen, mut before) = (BTreeSet::new(), BTreeSet::new());
    for end in ends {
        for (signed, state) in history(folder, list, end, &seen).unwrap_or_default() {
            seen.insert(signed.id());
            before.insert(state.previous);
            before.extend(state.resumes.into_iter().flatten());
        }
    }
    ends.iter().filter(|end| before.contains(end)).copied().collect()
}

/// Those of `ends` for which there is room: together they lead to at most 10,000 states that none of `own` is (protocol,
/// 4.3). Those that come first go first.
pub(crate) fn with_room(
    from: &Folder,
    to: &Folder,
    list: &Sha256Hash,
    own: &BTreeSet<Sha256Hash>,
    ends: &mut Vec<Sha256Hash>,
) {
    let both = Both::new(to, from);
    let mut kept = BTreeSet::new();
    ends.retain(|end| {
        let (mut open, mut new) = (vec![*end], BTreeSet::new());
        while let Some(id) = open.pop() {
            if id == *list || own.contains(&id) || kept.contains(&id) || new.contains(&id) {
                continue;
            }
            let Ok((_, state)) = object::<State>(&both, &id) else { continue };
            new.insert(id);
            if kept.len() + new.len() > STATES_MOST {
                return false;
            }
            open.extend(state.resumes.into_iter().flatten());
            open.push(state.previous);
        }
        kept.append(&mut new);
        true
    });
}

/// The ids of all states this folder has of a list, from its newest one on; none if they cannot be read.
pub(crate) fn led_to(folder: &Folder, list: &Sha256Hash) -> BTreeSet<Sha256Hash> {
    let states = folder.state(list).ok().flatten().and_then(|tip| history(folder, list, &tip, &BTreeSet::new()).ok());
    states.into_iter().flatten().map(|(signed, _)| signed.id()).collect()
}

/// Keeps the changes of key that count, and the states they name: whoever took states that a change makes void goes back to
/// those.
pub(crate) fn keep_changes(source: &impl Source, to: &Folder, keys: &Keys) -> Result<()> {
    let list = keys.list();
    for last in keys.epochs().iter().filter_map(|epoch| epoch.last).filter(|last| *last != list) {
        for (signed, _) in
            history(source, &list, &last, &BTreeSet::new()).context("the states before the change of key")?
        {
            to.put_signed(&signed)?;
        }
    }
    for id in keys.changes() {
        to.put_signed(&object::<KeyChange>(source, &id)?.0)?;
    }
    Ok(())
}

/// Copies the entries of the states from which branches part that were joined later: whoever stands on another branch goes
/// back to one of them.
fn forks_too(source: &impl Source, to: &Folder, list: &Sha256Hash, history: &[(Signed, State)]) {
    let mut before = BTreeSet::new();
    for (_, state) in history {
        if !before.insert(state.previous)
            && state.previous != *list
            && let Ok((_, fork)) = object::<State>(source, &state.previous)
        {
            let _ = content(source, to, &fork);
        }
    }
}

/// Copies the index and the parts of a state, and of those whose entries somebody may have to go back to for it: the one
/// before it, and the ends of the branches it resolved.
fn entries_too(source: &impl Source, to: &Folder, list: &Sha256Hash, state: &State) -> Result<()> {
    let before = [state.previous].into_iter().chain(state.resumes.iter().flatten().copied());
    for id in before.filter(|id| id != list) {
        if let Ok((_, before)) = object::<State>(source, &id) {
            let _ = content(source, to, &before);
        }
    }
    content(source, to, state)
}

/// Brings every work of these entries that is not whole in `to`.
pub(crate) fn bring_all(from: &Folder, to: &Folder, head: Option<&Head>) -> Result<Works> {
    let mut works = Works::default();
    for entry in head.iter().flat_map(|head| head.entries.entries.values()) {
        bring(from, to, entry, &mut works)?;
    }
    Ok(works)
}

/// How careful the target is with what it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Target {
    /// The own library: if its own state cannot be read, nothing is taken. Else an old state could be passed off as new.
    Own,
    /// A copy: what cannot be read there is written anew.
    Copy,
}

fn is_newer(both: &Both, id: &Sha256Hash, than: &Head) -> bool {
    let whole = both.to.signed(id).ok().flatten().is_some_and(|json| both.whole(&json, id));
    whole && object::<State>(both.to, id).is_ok_and(|(_, state)| state.number > than.state.number)
}

/// Brings the catalogue `list` and its works from one folder to the other. An error leaves the target as it was, but
/// for works and objects it may have more of; nothing names them yet. Gives the keys that count now, too. `others` are the
/// ends of branches that contradict what the target has.
pub(crate) fn transfer(
    from: &Folder,
    to: &Folder,
    list: &Sha256Hash,
    target: Target,
    others: &[Sha256Hash],
    known: &Known,
    now_ms: u64,
) -> Result<(Report, Keys)> {
    let both = Both::new(to, from);
    // What the library itself has lost, the other side and `known` bring back.
    let named = match (from.keys(list), target) {
        (Err(_), Target::Copy) => Vec::new(),
        (named, _) => named?,
    };
    let named = named.into_iter().chain(to.keys(list).unwrap_or_default());
    let (founding, name, keys) = keys_in(&both, list, named, known)?;
    let both = both.knowing(&keys);
    let mut notes = Vec::new();
    if !keys.missing.is_empty() {
        notes.push(format!("{} named there cannot be read and was passed over", count(keys.missing.len(), "change")));
    }
    if !keys.late.is_empty() {
        notes.push(
            "another change of the key turned up, which contradicts one followed for 90 days or more. It was not followed. \
             Ask whoever keeps the catalogue"
                .into(),
        );
    }
    let report = |head: Option<&Head>, became, taken_back, works, notes| Report {
        list: *list,
        name: name.clone(),
        state: head.map(|head| (head.state.number, head.signed.event().time.wall_ms)),
        became,
        taken_back,
        works,
        notes,
        unchecked: Vec::new(),
    };
    let keep_keys = || -> Result<()> {
        to.put_signed(&founding)?;
        // What they lead to has to be here before they are named.
        keep_changes(&both, to, &keys)?;
        Ok(to.set_keys(list, &keys.changes())?)
    };
    let Some(mut tip) = from.state(list)? else {
        let mine = to.state(list).ok().flatten().and_then(|id| taken(&both, &id).ok());
        return Ok((report(mine.as_ref(), Became::Unfinished, false, Works::default(), notes), keys));
    };
    // While changes of key contradict each other, a copy gets what stood before.
    let mut view = keys.clone();
    if target == Target::Copy {
        view = keys.undisputed();
        match follow::own(from, &view, &tip) {
            Ok(Some(stands)) => tip = stands.id,
            Ok(None) => bail!("no state of the library counts since the key was changed: `nefo publish` makes one"),
            Err(why) => return Err(why).context("the library's own catalogue is not in order"),
        }
    }
    let mine = match (to.state(list), target) {
        (Ok(None), _) => None,
        (Ok(Some(id)), _) => match (taken(&both, &id), target) {
            (Ok(head), _) => Some(head),
            (Err(e), Target::Own) => return Err(e).context("the own copy of the catalogue is damaged"),
            // Its content is damaged. If what is left shows that it is newer, it is not set back.
            (Err(_), Target::Copy) => {
                let ours = taken(from, &tip)?;
                match follow(&both, &view, Some(&ours), &[], &id, now_ms).map(|followed| followed.outcome) {
                    Err(Refused::Content(..) | Refused::Future(_)) | Ok(Outcome::Taken { .. }) => {
                        notes.push("the copy is damaged, too".into());
                        return Ok((report(None, Became::Behind, false, Works::default(), notes), keys));
                    }
                    Ok(Outcome::Contradiction { other, shared }) => {
                        let became = Became::Contradiction { other, shared };
                        return Ok((report(None, became, false, Works::default(), notes), keys));
                    }
                    // Something on the way down is missing, too. What the keeper signed with a higher number is newer.
                    Err(Refused::List(_)) if is_newer(&both, &id, &ours) => {
                        notes.push("the copy is damaged, too".into());
                        return Ok((report(None, Became::Behind, false, Works::default(), notes), keys));
                    }
                    _ => None,
                }
            }
        },
        (Err(_), Target::Copy) => None,
        (Err(e), Target::Own) => return Err(e.into()),
    };
    let had = mine.clone();
    let followed = match follow(&both, &view, mine.as_ref(), others, &tip, now_ms) {
        Ok(followed) => followed,
        // A joined end may be missing that only whoever comes new needs. A copy goes on to where the library stands all the same.
        Err(Refused::List(_))
            if target == Target::Copy && others.is_empty() && goes_on(&both, list, &tip, mine.as_ref()) =>
        {
            let head = Box::new(taken(&both, &tip)?);
            let outcome = Outcome::Taken { head, passed: None, unchecked: Vec::new(), apart: None };
            Followed { outcome, back: None, missed: Vec::new() }
        }
        Err(why) => {
            // That two changes of key contradict each other is worth knowing wherever the copy is taken next.
            if why == Refused::KeysDisputed {
                keep_keys()?;
            }
            // What was taken before stays valid, and is mended.
            let works = bring_all(from, to, mine.as_ref())?;
            return Ok((report(mine.as_ref(), Became::Refused(why.to_string()), false, works, notes), keys));
        }
    };
    let taken_back = followed.back.is_some();
    let base = followed.back.map_or(mine, |back| back.map(|head| *head));
    let mut open = followed.missed;
    let (head, became) = match followed.outcome {
        Outcome::Refused(why) => {
            let works = bring_all(from, to, base.as_ref())?;
            keep_keys()?;
            if taken_back {
                if let Some(base) = &base {
                    entries_too(&both, to, list, &base.state)?;
                    for (signed, _) in history(&both, list, &base.id, &BTreeSet::new())? {
                        to.put_signed(&signed)?;
                    }
                }
                to.set_state(list, base.as_ref().map(|base| &base.id))?;
            }
            let became = Became::Refused(why.to_string());
            return Ok((Report { unchecked: open, ..report(base.as_ref(), became, taken_back, works, notes) }, keys));
        }
        Outcome::Taken { head, passed, unchecked, apart } => {
            if apart.is_some() {
                notes.push(
                    "there are newer states that contradict each other. What all of them go on from was taken, and nothing \
                     newer is until whoever keeps the catalogue has resolved it"
                        .into(),
                );
            }
            if passed == Some(Refused::KeysDisputed) {
                notes.push(
                    "two changes of its key contradict each other. What stood before was taken, and nothing newer is until \
                     that is settled. Ask whoever keeps the catalogue"
                        .into(),
                );
            } else if let Some(why) = passed {
                notes.push(format!(
                    "there is a newer state, but it breaks a rule, so the newest good one was taken ({why}). Tell whoever keeps \
                     the catalogue"
                ));
            }
            open.retain(|end| !unchecked.contains(end));
            open.extend(unchecked);
            if !open.is_empty() {
                notes.push(format!(
                    "a contradiction was resolved, but the entries of {} are missing. So nobody can tell whether a work got lost",
                    count(open.len(), "branch")
                ));
            }
            (Some(*head), Became::Newer(base.map(|base| base.state.number)))
        }
        Outcome::Same => (base, Became::Same),
        Outcome::Behind => (base, Became::Behind),
        Outcome::Contradiction { other, shared } => (base, Became::Contradiction { other, shared }),
    };
    if let Some(had) = &had {
        let there = |work: &Sha256Hash| head.as_ref().is_some_and(|head| head.entries.entries.contains_key(work));
        let gone: Vec<&Entry> = had.entries.entries.values().filter(|entry| !there(&entry.work)).collect();
        if !gone.is_empty() {
            let titles: Vec<String> = gone.iter().take(5).map(|entry| format!("{:?}", entry.title)).collect();
            let more = if gone.len() > 5 { ", …" } else { "" };
            notes.push(format!(
                "{} not in the catalogue any more. The files were kept: {}{more}",
                count(gone.len(), "work"),
                titles.join(", ")
            ));
        }
    }

    // Works first, then what lists them, and last what names the state: whoever is interrupted has the old state.
    let works = bring_all(from, to, head.as_ref())?;
    if let Some(head) = &head {
        entries_too(&both, to, list, &head.state)?;
        let states = history(&both, list, &head.id, &BTreeSet::new())?;
        forks_too(&both, to, list, &states);
        let lost = lost(list, &states);
        if lost > 0 {
            notes.push(format!(
                "{} of a branch joined before cannot be found. Whoever comes new takes nothing of this catalogue without that",
                count(lost, "state")
            ));
        }
        for (signed, state) in &states {
            to.put_signed(signed)?;
            if state.resumes.is_some() {
                let _ = entries_too(&both, to, list, state);
            }
        }
    }
    for last in keys.epochs().iter().filter_map(|epoch| epoch.last).filter(|last| last != list) {
        let state = object::<State>(&both, &last)?.1;
        if content(&both, to, &state).is_err() {
            notes.push(format!("the entries of state {}, which a change of key names, are missing", state.number));
        }
    }
    keep_keys()?;
    to.set_state(list, head.as_ref().map(|head| &head.id))?;
    Ok((Report { unchecked: open, ..report(head.as_ref(), became, taken_back, works, notes) }, keys))
}

fn count(number: usize, what: &str) -> String {
    let several = if what.ends_with("ch") { "es" } else { "s" };
    if number == 1 { format!("1 {what}") } else { format!("{number} {what}{several}") }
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
