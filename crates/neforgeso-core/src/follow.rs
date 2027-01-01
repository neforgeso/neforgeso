// SPDX-License-Identifier: AGPL-3.0-or-later
//! Following a catalogue (protocol, 4.3 to 4.6): what a reader takes over, and what it refuses.
//!
//! The whole chain of states down to the last one taken, or to the first one, is read and checked. The short way over
//! `earlier` is checked as well, but not used yet: it is worth it only over a network.

use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

use kernoid_core::{Sha256Hash, log::DeviceId};
use kernoid_crypt::signed::Signed;

use crate::{
    Source,
    catalogue::{Catalogue, ContentError, PARTS_MOST},
    keys::Keys,
    list::{KeyChange, ListError, State, read, verify},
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

/// Why a state is refused.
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
    #[error("state {0} resolves a contradiction, but does not name the ends of the branches as it should")]
    Resumes(u64),
    /// The keeper signed it, but it has not the form of a state.
    #[error(transparent)]
    Form(ListError),
    #[error("two changes of key contradict each other; the list stands still")]
    KeysDisputed,
}

impl Refused {
    /// Whether the fault lies in the chain of states. Everybody sees it alike, so the state does not count, and nor does
    /// any that leads back through it.
    pub fn in_the_chain(&self) -> bool {
        use Refused::{Earlier, Form, KeyOrder, Keys, Number, Resumes};
        matches!(self, Form(_) | KeyOrder(_) | Number(..) | Earlier(_) | Keys(_) | Resumes(_))
    }

    /// Whether the content breaks a rule. Damaged or missing bytes do not: nobody goes back to an older state for them.
    pub fn breaks_a_rule(&self) -> bool {
        matches!(self, Refused::Content(_, why) if !matches!(why, ContentError::Missing(_) | ContentError::Damaged(..)))
    }
}

/// What a source has to say about a catalogue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// A newer state was taken.
    Taken {
        head: Box<Head>,
        /// Why a still newer one was not.
        passed: Option<Refused>,
        /// Ends of branches a contradiction had, whose entries could not be had. So nobody knows whether any got lost.
        unchecked: Vec<Sha256Hash>,
    },
    /// The source has the same state.
    Same,
    /// The source has an older state, or one that does not count because of a change of key, or that of a branch whose
    /// contradiction is resolved.
    Behind,
    /// Two branches contradict each other. Nothing is taken; `shared` is the last state both have.
    Contradiction { other: Sha256Hash, shared: Option<Sha256Hash> },
}

/// What following came to. `mine` is where the reader stands now, before `outcome`: a change of key can take it back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Followed {
    pub outcome: Outcome,
    /// Set if a change of key made the reader's own last state void: where it stands instead, `None` for the start.
    pub back: Option<Option<Box<Head>>>,
}

/// A state whose form, key and signature are right, and the place of its key.
struct Link {
    signed: Signed,
    state: State,
    place: usize,
    /// Why it cannot count, whatever it leads to. Then only `previous` and `number` say anything.
    fault: Option<Refused>,
}

/// Reads a state and checks what can be told from it alone and the list's keys.
fn link(source: &impl Source, keys: &Keys, id: &Sha256Hash) -> Result<Link, Refused> {
    let json = source.signed(id).map_err(|e| ListError::Unreadable("state", e))?.ok_or(ListError::Missing("state"))?;
    let (signed, state, fault) = match read::<State>(&json, id) {
        Ok((signed, state)) => {
            let parts = state.parts.is_power_of_two() && state.parts <= PARTS_MOST;
            let why = || Refused::Form(ListError::Unreadable("state", format!("{} parts", state.parts)));
            let fault = (!parts).then(why);
            (signed, state, fault)
        }
        Err(why @ ListError::Unreadable(..)) => {
            let (signed, state) = State::without_form(&json, id).ok_or(why.clone())?;
            (signed, state, Some(Refused::Form(why)))
        }
        Err(why) => return Err(why.into()),
    };
    if state.list != keys.list() {
        return Err(ListError::Other("state").into());
    }
    let Some(place) = keys.place(signed.key()) else {
        // The id covers the device, not the key beside the event: another key there may be anybody's work.
        let named = signed.key().hex().parse().is_ok_and(|device: DeviceId| device == *signed.event().device());
        return Err(if named { Refused::ForeignKey(state.number) } else { ListError::Signature("state").into() });
    };
    verify::<State>(&signed, &keys.epochs()[place].key)?;
    Ok(Link { signed, state, place, fault })
}

/// The states that lead to those asked for, and which of them count.
struct Chains<'a, S> {
    source: &'a S,
    keys: &'a Keys,
    links: BTreeMap<Sha256Hash, Link>,
    /// Of each state that counts, the newest one up to it whose number is divisible by 100. Of the others, the lowest
    /// fault in the chain.
    counts: BTreeMap<Sha256Hash, Result<Option<Sha256Hash>, Refused>>,
}

impl<'a, S: Source> Chains<'a, S> {
    fn new(source: &'a S, keys: &'a Keys) -> Self {
        Chains { source, keys, links: BTreeMap::new(), counts: BTreeMap::new() }
    }

    /// Reads `tip` and all states it leads to, by `previous` and by `resumes` – or only down to `known`, which was taken
    /// before, if no contradiction was resolved after it.
    fn load(&mut self, tip: &Sha256Hash, known: Option<&Head>) -> Result<(), Refused> {
        let read = self.read(tip, known);
        if read.is_err() {
            // What was read on the way to something missing leads nowhere.
            let Chains { links, counts, .. } = self;
            links.retain(|id, _| counts.contains_key(id));
        }
        read
    }

    fn read(&mut self, tip: &Sha256Hash, known: Option<&Head>) -> Result<(), Refused> {
        // Once there are branches, all is needed down to where they part.
        let (mut open, mut branches) = (vec![(*tip, false)], false);
        while let Some((id, end)) = open.pop() {
            if id == self.keys.list() || self.links.contains_key(&id) {
                continue;
            }
            let link = match link(self.source, self.keys, &id) {
                // Without it, the state that names it as an end does not count.
                Err(Refused::ForeignKey(_)) if end => continue,
                link => link?,
            };
            let (previous, ends) = (link.state.previous, link.state.resumes.clone());
            self.links.insert(id, link);
            if let Some(known) = known.filter(|known| known.id == id && !branches) {
                self.counts.insert(id, Ok(known.hundred()));
                break;
            }
            branches |= ends.is_some();
            open.extend(ends.into_iter().flatten().map(|end| (end, true)));
            open.push((previous, false));
        }
        // What a state leads to has a lower number, or the state does not count.
        let new = self.links.iter().filter(|(id, _)| !self.counts.contains_key(id));
        let mut new: Vec<(u64, Sha256Hash)> = new.map(|(id, link)| (link.state.number, *id)).collect();
        new.sort_unstable();
        for (_, id) in new {
            let verdict = self.judge(&id, &self.links[&id]);
            self.counts.insert(id, verdict);
        }
        Ok(())
    }

    /// Whether a state counts, when all with a lower number have been judged.
    fn judge(&self, id: &Sha256Hash, Link { state, place, fault, .. }: &Link) -> Result<Option<Sha256Hash>, Refused> {
        if let Some(fault) = fault {
            return Err(fault.clone());
        }
        let (number, epochs) = (state.number, self.keys.epochs());
        let named = match &state.keys {
            Some(named) => *place > 0 && epochs[*place].ids.contains(named),
            None => *place == 0,
        };
        let (before, from, hundred) = if state.previous == self.keys.list() {
            (0, 0, None)
        } else {
            let previous = &self.links[&state.previous];
            let counts = self.counts.get(&state.previous).ok_or(Refused::Number(number, previous.state.number))?;
            (previous.state.number, previous.place, counts.clone()?)
        };
        if !named {
            return Err(Refused::Keys(number));
        }
        let highest = match &state.resumes {
            None => before,
            Some(ends) => self.highest(ends, state, *place).ok_or(Refused::Resumes(number))?,
        };
        if highest.checked_add(1) != Some(number) {
            return Err(Refused::Number(number, highest));
        }
        // Between two keys lies exactly the state the change names – also if a key in between never signed one.
        if from > *place || epochs[from + 1..=*place].iter().any(|epoch| epoch.last != Some(state.previous)) {
            return Err(Refused::KeyOrder(number));
        }
        if state.earlier != hundred {
            return Err(Refused::Earlier(number));
        }
        Ok(if number.is_multiple_of(100) { Some(*id) } else { hundred })
    }

    /// The highest number among the ends a state resumes; none if they are not as they should be.
    fn highest(&self, ends: &[Sha256Hash], state: &State, place: usize) -> Option<u64> {
        let several = ends.len() > 1 && BTreeSet::from_iter(ends).len() == ends.len();
        if !several || !ends.contains(&state.previous) {
            return None;
        }
        let number = |end: &Sha256Hash| {
            let link = self.links.get(end)?;
            // A branch of an old key is void, and no end of anything.
            let right = self.counts.get(end)?.is_ok() && (*end == state.previous || link.place == place);
            right.then_some(link.state.number)
        };
        ends.iter().map(number).try_fold(0, |highest, number| Some(highest.max(number?)))
    }

    /// A state and those before it, by `previous` alone, the newest first, as far as they were read.
    fn line(&self, tip: &Sha256Hash) -> impl Iterator<Item = (Sha256Hash, &Link)> {
        let mut next = *tip;
        std::iter::from_fn(move || {
            let (id, link) = (next, self.links.get(&next)?);
            next = link.state.previous;
            Some((id, link))
        })
    }

    /// Whether `tip` leads to `to`, also through a branch whose contradiction it has resolved.
    fn leads_to(&self, tip: &Sha256Hash, to: &Sha256Hash) -> bool {
        let (mut open, mut seen) = (vec![*tip], BTreeSet::new());
        while let Some(id) = open.pop() {
            if id == *to {
                return true;
            }
            if let Some(link) = self.links.get(&id).filter(|_| seen.insert(id)) {
                open.extend(link.state.resumes.iter().flatten());
                open.push(link.state.previous);
            }
        }
        false
    }

    /// The last state that `one` and `other` both lead to by `previous`.
    fn shared(&self, one: &Sha256Hash, other: &Sha256Hash) -> Option<Sha256Hash> {
        let theirs: BTreeSet<Sha256Hash> = self.line(other).map(|(id, _)| id).collect();
        self.line(one).map(|(id, _)| id).find(|id| theirs.contains(id))
    }

    /// Whether the branch of `tip` resolved a contradiction that the one of `other` knows nothing of.
    fn resolved(&self, tip: &Sha256Hash, other: &Sha256Hash) -> bool {
        self.line(tip).any(|(id, link)| link.state.resumes.is_some() && !self.leads_to(other, &id))
    }

    /// Whether `tip` leads to `other`, or resolves a contradiction, and `other` does not. If both do, neither settles the
    /// other: they would overtake each other for ever, and a reader would change sides each time.
    fn resumed(&self, tip: &Sha256Hash, other: &Sha256Hash) -> bool {
        self.leads_to(tip, other) || self.resolved(tip, other) && !self.resolved(other, tip)
    }

    /// Whether nobody who stood at `other` loses anything with `new`: it leads there, or alone of both resolves a
    /// contradiction and has all works of that branch. Only a higher number is taken then.
    fn covers(&self, new: &Head, other: &Sha256Hash) -> bool {
        if self.leads_to(&new.id, other) {
            return true;
        }
        let higher = self.links.get(other).is_some_and(|link| link.state.number < new.state.number);
        // Entries that nobody has cannot be waited for: one signed state without any would block for ever.
        higher
            && self.resumed(&new.id, other)
            && self.entries(other).map_or(true, |entries| entries.without(&new.entries).next().is_none())
    }

    fn entries(&self, id: &Sha256Hash) -> Result<Catalogue, Refused> {
        let state = &self.links[id].state;
        Catalogue::read(self.source, &state.index, state.parts, state.count)
            .map_err(|e| Refused::Content(state.number, e))
    }

    fn head(&self, id: &Sha256Hash) -> Result<Head, Refused> {
        let Link { signed, state, .. } = &self.links[id];
        Ok(Head { id: *id, signed: signed.clone(), state: state.clone(), entries: self.entries(id)? })
    }

    /// Checks the entries of `new` for a reader who stood at `before`, and against the branches of each contradiction
    /// resolved since then. Gives the ends whose entries could not be had.
    fn check(&self, new: &Head, before: Option<&Head>) -> Result<Vec<Sha256Hash>, Refused> {
        check_content(new, before)?;
        let content = |e| Refused::Content(new.state.number, e);
        let mut unchecked = Vec::new();
        for (_, link) in self.line(&new.id).take_while(|(id, _)| before.is_none_or(|before| before.id != *id)) {
            for end in link.state.resumes.iter().flatten() {
                let Ok(entries) = self.entries(end) else {
                    unchecked.push(*end);
                    continue;
                };
                if *end == link.state.previous {
                    // What came from another branch is new in the state that brought it in.
                    new.entries
                        .check_after(new.state.number, Some((link.state.number - 1, &entries)))
                        .map_err(content)?;
                } else if let Some(gone) = entries.without(&new.entries).next() {
                    return Err(content(ContentError::Disappeared(gone)));
                }
            }
        }
        Ok(unchecked)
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
                let mut chains = Chains::new(source, keys);
                chains.load(&last, None)?;
                if let Some(counts) = chains.counts.get(&last) {
                    counts.clone()?;
                }
                open.insert(chains.line(&last).map(|(id, _)| id).collect());
            }
            if counting[&place].contains(&id) {
                return Ok(Some(id));
            }
        }
        id = state.previous;
    }
    Ok(None)
}

/// Reads a state that was taken before, with its entries.
pub fn head(source: &impl Source, keys: &Keys, id: &Sha256Hash) -> Result<Head, Refused> {
    link(source, keys, id)?;
    taken(source, id)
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
    let mut chains = Chains::new(source, keys);
    chains.load(&stands, None)?;
    chains.counts[&stands].clone()?;
    let head = chains.head(&stands)?;
    check_content(&head, None)?;
    Ok(Some(head))
}

fn check_content(new: &Head, before: Option<&Head>) -> Result<(), Refused> {
    let content = |e| Refused::Content(new.state.number, e);
    new.entries.check_after(new.state.number, before.map(|b| (b.state.number, &b.entries))).map_err(content)?;
    new.entries.check_shelves(&new.state.shelves).map_err(content)
}

/// Compares the state `tip` with the reader's own. `source` gives the objects of both sides. `others` are the ends of
/// branches the reader knows that contradict its own state: until a state settles them all, nothing is taken.
pub fn follow(
    source: &impl Source,
    keys: &Keys,
    mine: Option<&Head>,
    others: &[Sha256Hash],
    tip: &Sha256Hash,
    now_ms: u64,
) -> Result<Followed, Refused> {
    follow_in(&mut Chains::new(source, keys), false, mine, others, tip, now_ms)
}

/// Compares each of `tips` with the reader's own state, as [`follow`] does. What they share is read and checked once: there
/// may be many branches of a list with a long history.
pub fn follow_each(
    source: &impl Source,
    keys: &Keys,
    mine: &Head,
    tips: &[Sha256Hash],
    now_ms: u64,
) -> Vec<Result<Followed, Refused>> {
    let mut chains = Chains::new(source, keys);
    tips.iter().map(|tip| follow_in(&mut chains, true, Some(mine), &[], tip, now_ms)).collect()
}

/// The newest state that the states of all changes of key in dispute go on from: what stood before stays valid.
fn before_dispute(source: &impl Source, keys: &Keys) -> Result<Option<Sha256Hash>, Refused> {
    let mut chains = Chains::new(source, keys);
    let mut shared: Option<Sha256Hash> = None;
    for id in &keys.disputed {
        const WHAT: &str = "change of key";
        let json = source.signed(id).map_err(|e| ListError::Unreadable(WHAT, e))?.ok_or(ListError::Missing(WHAT))?;
        let last = read::<KeyChange>(&json, id)?.1.last;
        if last == keys.list() {
            return Ok(None);
        }
        chains.load(&last, None)?;
        shared = match shared {
            None => Some(last),
            Some(before) => match chains.shared(&before, &last) {
                None => return Ok(None),
                shared => shared,
            },
        };
    }
    Ok(shared)
}

/// `whole`: the states are only compared, and nothing is taken instead of `tip`. Every chain is read down to its start, so
/// that `chains` can be used again.
fn follow_in<S: Source>(
    chains: &mut Chains<S>,
    whole: bool,
    mine: Option<&Head>,
    others: &[Sha256Hash],
    tip: &Sha256Hash,
    now_ms: u64,
) -> Result<Followed, Refused> {
    let (source, keys) = (chains.source, chains.keys);
    if !keys.disputed.is_empty() {
        // Whoever has nothing yet takes what stood before.
        let before = if mine.is_none() { before_dispute(source, keys)? } else { None };
        let Some(before) = before else { return Err(Refused::KeysDisputed) };
        let mut followed = follow(source, &keys.undisputed(), None, others, &before, now_ms)?;
        if let Outcome::Taken { passed, .. } = &mut followed.outcome {
            *passed = Some(Refused::KeysDisputed);
        }
        return Ok(followed);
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
    let old = |place: usize| place + 1 < keys.epochs().len();
    let void = old(link(source, keys, tip)?.place) && standing(source, keys, tip)? != Some(*tip);
    // What stands instead of a void state is the one the newest change of key names.
    let instead = keys.newest().last.filter(|last| void && !whole && *last != keys.list());
    if void && instead.is_none() || instead.is_some() && instead == base.as_ref().map(|base| base.id) {
        return done(Outcome::Behind);
    }
    let tip = instead.as_ref().unwrap_or(tip);
    // To find where branches part, all of them are needed down to there.
    chains.load(tip, base.as_ref().filter(|_| others.is_empty() && !whole))?;
    for other in others {
        chains.load(other, None)?;
    }

    // The newest state that counts, and why those after it do not.
    let mut passed = chains.counts[tip].clone().err();
    let mut top = chains.line(tip).find(|(id, _)| chains.counts[id].is_ok()).map(|(id, _)| id);
    if let Some(id) = top.filter(|id| old(chains.links[id].place)) {
        top = standing(source, keys, &id)?;
    }
    let behind = |passed: Option<Refused>| passed.map_or_else(|| done(Outcome::Behind), Err);
    let Some(top) = top else { return behind(passed) };

    // From which state on the new one is compared: the own one, or the last one before the branches parted.
    let mut before = base.clone();
    let mut parted = None;
    if let Some(base) = &base
        && !chains.line(&top).any(|(id, _)| id == base.id)
    {
        chains.load(&base.id, None)?;
        chains.counts[&base.id].clone()?;
        if chains.covers(base, &top) {
            return behind(passed);
        }
        parted = Some(base.id);
        let shared = chains.shared(&base.id, &top);
        if !chains.resumed(&top, &base.id) {
            return done(Outcome::Contradiction { other: top, shared });
        }
        before = shared.map(|id| chains.head(&id)).transpose()?;
    }

    // The ends of branches that a refused state was to join. Whoever stands before they part takes none of them.
    let counting = |end: &Sha256Hash| {
        let place = chains.links.get(end).filter(|_| chains.counts.get(end).is_some_and(Result::is_ok))?.place;
        (!old(place) || standing(source, keys, end) == Ok(Some(*end))).then_some(*end)
    };
    let named = |state: &State| -> Vec<Sha256Hash> {
        let ends = state.resumes.iter().flatten().filter(|_| base.is_some() && !whole);
        ends.filter_map(counting).collect()
    };
    let faulty = chains.line(tip).take_while(|(id, _)| chains.counts[id].is_err());
    let mut refused_ends: Vec<Sha256Hash> = faulty.flat_map(|(_, link)| named(&link.state)).collect();
    let mut kept_out = None;
    let line: Vec<Sha256Hash> = chains.line(&top).map(|(id, _)| id).collect();
    for id in line.iter().take_while(|id| before.as_ref().is_none_or(|before| before.id != **id)) {
        let unsettled = |settled: &dyn Fn(&Sha256Hash) -> bool| {
            let own = parted.iter().map(|own| (own, top)).chain(others.iter().map(|other| (other, *other)));
            let (branch, other) = own.into_iter().find(|(branch, _)| !settled(branch))?;
            Some(Outcome::Contradiction { other, shared: chains.shared(id, branch) })
        };
        if let Some(contradiction) = unsettled(&|branch| chains.resumed(id, branch)) {
            return done(contradiction);
        }
        let apart = |end: &&Sha256Hash| !chains.leads_to(id, end) && !chains.leads_to(end, id);
        if let Some(end) = refused_ends.iter().find(apart) {
            // What stood before they parted may still be taken.
            kept_out.get_or_insert(Outcome::Contradiction { other: *end, shared: chains.shared(id, end) });
            continue;
        }
        // A later state repairs the date of those before it. But nobody goes back for it: else a thief could put states for
        // months to come on one stick, and a reader would take one after the other (protocol, 4.5, rule 2).
        let Link { signed, state, .. } = &chains.links[id];
        if signed.event().time.wall_ms > now_ms.saturating_add(AHEAD_MS) {
            return Err(Refused::Future(state.number));
        }
        let checked = chains.head(id).and_then(|new| {
            if let Some(contradiction) = unsettled(&|branch| chains.covers(&new, branch)) {
                return Ok(contradiction);
            }
            let mut unchecked = chains.check(&new, before.as_ref())?;
            // That an end leads to a branch says nothing about whether that end still had all of its works.
            for branch in parted.iter().chain(others) {
                match chains.entries(branch) {
                    Ok(entries) => {
                        if let Some(gone) = entries.without(&new.entries).next() {
                            return Err(Refused::Content(new.state.number, ContentError::Disappeared(gone)));
                        }
                    }
                    Err(_) if unchecked.contains(branch) => {}
                    Err(_) => unchecked.push(*branch),
                }
            }
            Ok(Outcome::Taken { head: Box::new(new), passed: passed.clone(), unchecked })
        });
        match checked {
            Ok(outcome) => return done(outcome),
            Err(why) if why.breaks_a_rule() => {
                refused_ends.extend(named(state));
                passed = passed.or(Some(why));
            }
            Err(why) => return Err(why),
        }
    }
    kept_out.map_or_else(|| behind(passed), done)
}

/// The ends of the branches these states stand in, with their numbers: those that none of the others leads to.
pub fn ends(source: &impl Source, keys: &Keys, states: &[Sha256Hash]) -> Result<Vec<(Sha256Hash, u64)>, Refused> {
    let mut chains = Chains::new(source, keys);
    for id in states {
        chains.load(id, None)?;
        chains.counts[id].clone()?;
    }
    let led_to = |id| states.iter().any(|other| other != id && chains.leads_to(other, id));
    let ends: BTreeSet<&Sha256Hash> = states.iter().filter(|id| !led_to(id)).collect();
    Ok(ends.into_iter().map(|id| (*id, chains.links[id].state.number)).collect())
}
