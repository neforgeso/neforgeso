// SPDX-License-Identifier: AGPL-3.0-or-later
//! Following a catalogue (protocol, 4.3 to 4.6): what a reader takes over, and what it refuses.
//!
//! The whole chain of states down to the last one taken, or to the first one, is read and checked. The short way over
//! `earlier` is checked as well, but not used yet: it is worth it only over a network.

use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

use kernoid_core::Sha256Hash;
use kernoid_crypt::signed::Signed;

use crate::{
    Source,
    catalogue::{Catalogue, ContentError},
    keys::Keys,
    list::{ListError, State, read, verify},
};

/// How far ahead of the own clock a state may be dated.
pub(crate) const AHEAD_MS: u64 = 24 * 60 * 60 * 1000;

/// A state that was taken, with its entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub id: Sha256Hash,
    pub signed: Signed,
    pub state: State,
    pub entries: Catalogue,
}

impl Head {
    /// The newest state up to this one whose number is divisible by 100.
    pub(crate) fn hundred(&self) -> Option<Sha256Hash> {
        if self.state.number.is_multiple_of(100) { Some(self.id) } else { self.state.earlier }
    }
}

/// Why a state is refused. The reader stays where it is.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error(transparent)]
    List(#[from] ListError),
    #[error("state {0}: {1}")]
    Content(u64, ContentError),
    #[error("state {0} is signed with a key that does not belong to the list")]
    ForeignKey(u64),
    #[error("state {0} is of an older key, but follows one of a newer key, or the change of key names another state")]
    KeyOrder(u64),
    #[error("state {0} follows one with the number {1}")]
    Number(u64, u64),
    #[error("state {0} does not name the right earlier state")]
    Earlier(u64),
    #[error("state {0} names another change of key than the one its key began with")]
    Keys(u64),
    #[error("state {0} is dated more than a day ahead of this device's clock")]
    Future(u64),
    #[error("state {0} resolves a contradiction, which this version cannot follow yet")]
    Resumes(u64),
    #[error("two changes of key contradict each other; the list stands still")]
    KeysDisputed,
}

/// What a source has to say about a catalogue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Newer states were taken: all from the one after the last one taken to the new head.
    Taken { head: Box<Head>, states: Vec<Sha256Hash> },
    /// The source has the same state.
    Same,
    /// The source has an older state, or one that does not count because of a change of key.
    Behind,
    /// The source goes on from an earlier state differently. Nothing is taken; `shared` is the last state both have.
    Contradiction { other: Sha256Hash, shared: Option<Sha256Hash> },
}

/// What following came to. `mine` is where the reader stands now, before `outcome`: a change of key can take it back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Followed {
    pub outcome: Outcome,
    /// Set if a change of key made the reader's own last state void: where it stands instead, `None` for the start.
    pub back: Option<Option<Box<Head>>>,
}

type Link = (Sha256Hash, Signed, State);

/// Reads a state and checks what can be told from it alone and the list's keys. Gives the place of its key.
fn state(source: &impl Source, keys: &Keys, id: &Sha256Hash) -> Result<(Link, usize), Refused> {
    let json = source.signed(id).map_err(|e| ListError::Unreadable("state", e))?.ok_or(ListError::Missing("state"))?;
    let (signed, state) = read::<State>(&json, id)?;
    let number = state.number;
    if state.list != keys.list() {
        return Err(ListError::Other("state").into());
    }
    let place = keys.place(signed.key()).ok_or(Refused::ForeignKey(number))?;
    let epoch = &keys.epochs()[place];
    verify::<State>(&signed, &epoch.key)?;
    if state.resumes.is_some() {
        return Err(Refused::Resumes(number));
    }
    let right = match &state.keys {
        Some(named) => place > 0 && epoch.ids.contains(named),
        None => place == 0,
    };
    if !right {
        return Err(Refused::Keys(number));
    }
    Ok(((*id, signed, state), place))
}

/// The chain from `tip` down to `until`, which is left out, or to the first state; the newest first. Whether `until` was
/// reached is said beside it.
fn walk(
    source: &impl Source,
    keys: &Keys,
    tip: &Sha256Hash,
    until: Option<&Sha256Hash>,
) -> Result<(Vec<Link>, bool), Refused> {
    let mut chain: Vec<Link> = Vec::new();
    let mut id = *tip;
    let mut above: Option<(u64, usize)> = None;
    loop {
        let reached = until == Some(&id);
        let start = id == keys.list();
        // Between two keys lies exactly the state the change names – also if a key in between never signed one.
        let crossed = |from: usize, to: usize| keys.epochs()[from + 1..=to].iter().all(|epoch| epoch.last == Some(id));
        if start {
            let (number, place) = above.ok_or(ListError::Other("state"))?;
            if number != 1 {
                return Err(Refused::Number(number, 0));
            }
            if !crossed(0, place) {
                return Err(Refused::KeyOrder(number));
            }
            return Ok((chain, false));
        }
        let (link, place) = state(source, keys, &id)?;
        let number = link.2.number;
        if let Some((above, key_above)) = above {
            if above != number + 1 {
                return Err(Refused::Number(above, number));
            }
            if place > key_above || !crossed(place, key_above) {
                return Err(Refused::KeyOrder(above));
            }
        }
        if reached {
            return Ok((chain, true));
        }
        if number == 0 {
            return Err(Refused::Number(0, 0));
        }
        above = Some((number, place));
        id = link.2.previous;
        chain.push(link);
    }
}

/// Where a reader stands that took the state `id`: there, or, if changes of key made it void, at the last state before it
/// that counts; `None` for the start.
fn standing(source: &impl Source, keys: &Keys, id: &Sha256Hash) -> Result<Option<Sha256Hash>, Refused> {
    let mut counting: BTreeMap<usize, BTreeSet<Sha256Hash>> = BTreeMap::new();
    let mut id = *id;
    while id != keys.list() {
        let json =
            source.signed(&id).map_err(|e| ListError::Unreadable("state", e))?.ok_or(ListError::Missing("state"))?;
        let (signed, state) = read::<State>(&json, &id)?;
        // A key that is not there any more was one of an emergency, beaten by a planned change.
        if let Some(place) = keys.place(signed.key()) {
            // Damage, not a void state: going back for it would let an old copy pass as the newest.
            verify::<State>(&signed, &keys.epochs()[place].key)?;
            let Some(next) = keys.epochs().get(place + 1) else { return Ok(Some(id)) };
            let last = next.last.expect("only the first key has none before it");
            if let Entry::Vacant(open) = counting.entry(place) {
                let chain = if last == keys.list() { Vec::new() } else { walk(source, keys, &last, None)?.0 };
                open.insert(chain.into_iter().map(|(id, ..)| id).collect());
            }
            if counting[&place].contains(&id) {
                return Ok(Some(id));
            }
        }
        id = state.previous;
    }
    Ok(None)
}

/// Checks `earlier` along a chain, the oldest state first.
fn check_earlier(chain: &[Link], mut hundred: Option<Sha256Hash>) -> Result<(), Refused> {
    for (id, _, state) in chain.iter().rev() {
        if state.earlier != hundred {
            return Err(Refused::Earlier(state.number));
        }
        if state.number.is_multiple_of(100) {
            hundred = Some(*id);
        }
    }
    Ok(())
}

/// Reads a state that was taken before, with its entries.
pub fn head(source: &impl Source, keys: &Keys, id: &Sha256Hash) -> Result<Head, Refused> {
    let ((id, signed, state), _) = state(source, keys, id)?;
    let entries = Catalogue::read(source, &state.index, state.parts, state.count)
        .map_err(|e| Refused::Content(state.number, e))?;
    Ok(Head { id, signed, state, entries })
}

/// Reads a state the reader took before, when other keys may have counted: only the hashes are checked.
pub fn taken(source: &impl Source, id: &Sha256Hash) -> Result<Head, Refused> {
    let json = source.signed(id).map_err(|e| ListError::Unreadable("state", e))?.ok_or(ListError::Missing("state"))?;
    let (signed, state) = read::<State>(&json, id)?;
    let entries = Catalogue::read(source, &state.index, state.parts, state.count)
        .map_err(|e| Refused::Content(state.number, e))?;
    Ok(Head { id: *id, signed, state, entries })
}

/// Where a list stands whose newest state here is `tip`, with everything before it checked as a reader would who comes
/// new – but for the date, so that its keeper can go on after a clock was wrong. `None` if no state counts.
pub fn own(source: &impl Source, keys: &Keys, tip: &Sha256Hash) -> Result<Option<Head>, Refused> {
    let Some(stands) = standing(source, keys, tip)? else { return Ok(None) };
    let (chain, _) = walk(source, keys, &stands, None)?;
    check_earlier(&chain, None)?;
    let head = head(source, keys, &stands)?;
    check_content(&head, None)?;
    Ok(Some(head))
}

fn check_content(new: &Head, before: Option<&Head>) -> Result<(), Refused> {
    let content = |e| Refused::Content(new.state.number, e);
    new.entries.check_after(new.state.number, before.map(|b| (b.state.number, &b.entries))).map_err(content)?;
    new.entries.check_shelves(&new.state.shelves).map_err(content)
}

/// Compares the state `tip` with the reader's own. `source` gives the objects of both sides.
pub fn follow(
    source: &impl Source,
    keys: &Keys,
    mine: Option<&Head>,
    tip: &Sha256Hash,
    now_ms: u64,
) -> Result<Followed, Refused> {
    if !keys.disputed.is_empty() {
        return Err(Refused::KeysDisputed);
    }
    let mut base = mine.cloned();
    let mut back = None;
    if let Some(own) = mine {
        let stands = standing(source, keys, &own.id)?;
        if stands != Some(own.id) {
            base = stands.map(|id| head(source, keys, &id)).transpose()?;
            back = Some(base.clone().map(Box::new));
        }
    }
    let done = |outcome| Ok(Followed { outcome, back: back.clone() });
    if base.as_ref().is_some_and(|base| base.id == *tip) {
        return done(Outcome::Same);
    }
    let ((_, signed, new), place) = state(source, keys, tip)?;
    if place + 1 < keys.epochs().len() && standing(source, keys, tip)? != Some(*tip) {
        return done(Outcome::Behind);
    }
    let (chain, reached) = walk(source, keys, tip, base.as_ref().map(|base| &base.id))?;
    if let Some(base) = &base
        && !reached
    {
        let (own, _) = walk(source, keys, &base.id, None)?;
        if own.iter().any(|(id, ..)| id == tip) {
            return done(Outcome::Behind);
        }
        let shared = own.iter().map(|(id, ..)| *id).find(|id| chain.iter().any(|(theirs, ..)| theirs == id));
        return done(Outcome::Contradiction { other: *tip, shared });
    }
    check_earlier(&chain, base.as_ref().and_then(Head::hundred))?;
    // Only the state one would stand at: a later one repairs the date of those before it.
    if signed.event().time.wall_ms > now_ms.saturating_add(AHEAD_MS) {
        return Err(Refused::Future(new.number));
    }
    let new = head(source, keys, tip)?;
    check_content(&new, base.as_ref())?;
    let states = chain.iter().rev().map(|(id, ..)| *id).collect();
    done(Outcome::Taken { head: Box::new(new), states })
}
