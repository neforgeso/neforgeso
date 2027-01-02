// SPDX-License-Identifier: AGPL-3.0-or-later
//! Following a catalogue (protocol, 4.3 to 4.6): what a reader takes over, and what it refuses.
//!
//! The whole chain of states down to the last one taken, or to the first one, is read and checked. `earlier` is checked as
//! well, but leads past no state: over a network it helps to fetch many of them at the same time.

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    ops::Deref,
    rc::Rc,
};

use kernoid_core::{Sha256Hash, log::DeviceId};
use kernoid_crypt::{pq::HybridVerifyingKey, signed::Signed};

use crate::{
    Source,
    catalogue::{Catalogue, ContentError, PARTS_MOST},
    keys::Keys,
    list::{ENDS_MOST, KeyChange, ListError, STATES_MOST, State, read, verify},
    listed::{Latest, Listed},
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
        hundred(&self.id, &self.state)
    }
}

fn hundred(id: &Sha256Hash, state: &State) -> Option<Sha256Hash> {
    if state.number.is_multiple_of(100) { Some(*id) } else { state.earlier }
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
    #[error("state {0} is signed with the key of a change that does not count")]
    VoidKey(u64),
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
    /// Nobody takes, keeps or hands on such a state: it is as if nobody had it.
    #[error("state {0} leads to more than {STATES_MOST} states, and a list may have no more")]
    TooMany(u64),
}

impl Refused {
    /// Whether the fault lies in the chain of states. Everybody sees it alike, so the state does not count, and nor does
    /// any that leads back through it.
    pub fn in_the_chain(&self) -> bool {
        use Refused::{Earlier, Form, KeyOrder, Keys, Number, Resumes, VoidKey};
        matches!(self, Form(_) | VoidKey(_) | KeyOrder(_) | Number(..) | Earlier(_) | Keys(_) | Resumes(_))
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
        /// The end of a branch for which a newer state was not taken: this one is what all branches share, and the
        /// contradiction lasts.
        apart: Option<Sha256Hash>,
    },
    /// The source has the same state.
    Same,
    /// The source has an older state, or one that does not count because of a change of key, or that of a branch whose
    /// contradiction is resolved.
    Behind,
    /// Two branches contradict each other. Nothing is taken; `shared` is the last state both have.
    Contradiction { other: Sha256Hash, shared: Option<Sha256Hash> },
    /// Nothing is taken, for this reason. Said like this only if changes of key say where the reader stands all the same,
    /// else it is an error.
    Refused(Refused),
}

/// What following came to. `mine` is where the reader stands now, before `outcome`: a change of key can take it back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Followed {
    pub outcome: Outcome,
    /// Set if a change of key, or one of several that contradict each other, made the reader's own last state void: where it
    /// stands instead, `None` for the start.
    pub back: Option<Option<Box<Head>>>,
    /// Ends of branches joined before `back` that are missing, or whose entries are: nobody knows whether `back` has all of
    /// their works.
    pub missed: Vec<Sha256Hash>,
}

/// A state as it was signed.
struct Form {
    signed: Signed,
    state: State,
    /// Why its form is wrong. Then only what leads on from it can be used.
    wrong: Option<Refused>,
    /// Whether the signature was found right.
    verified: Cell<bool>,
}

/// A state whose form, key and signature are right, and the place of its key.
#[derive(Clone)]
struct Link {
    form: Rc<Form>,
    place: usize,
    /// Why it cannot count, whatever it leads to. Then only `previous` and `number` say anything.
    fault: Option<Refused>,
}

impl Deref for Link {
    type Target = Form;

    fn deref(&self) -> &Form {
        &self.form
    }
}

/// A [`Head`] as it is used here: what states have in common is there once.
#[derive(Clone)]
struct Stood {
    id: Sha256Hash,
    form: Rc<Form>,
    entries: Rc<Listed>,
}

impl Stood {
    fn of(head: &Head) -> Self {
        let Head { id, signed, state, entries } = head;
        let form = Form { signed: signed.clone(), state: state.clone(), wrong: None, verified: Cell::new(false) };
        Stood { id: *id, form: Rc::new(form), entries: Rc::new(entries.into()) }
    }

    fn state(&self) -> &State {
        &self.form.state
    }

    fn into_head(self) -> Head {
        let entries = Rc::try_unwrap(self.entries).unwrap_or_else(|entries| entries.as_ref().clone());
        let Form { signed, state, .. } = self.form.as_ref();
        Head { id: self.id, signed: signed.clone(), state: state.clone(), entries: entries.into_catalogue() }
    }
}

/// The states that one leads to by `previous`, itself first.
struct Line {
    ids: Vec<Sha256Hash>,
    all: BTreeSet<Sha256Hash>,
}

/// What a source has of a list, seen with these keys. In one run each state is read and verified once; what is missing or
/// damaged is looked for again.
struct View<'a, S> {
    source: &'a S,
    keys: &'a Keys,
    forms: Rc<RefCell<BTreeMap<Sha256Hash, Rc<Form>>>>,
    latest: Rc<Latest>,
    /// These depend on the keys.
    links: RefCell<BTreeMap<Sha256Hash, Link>>,
    lines: RefCell<BTreeMap<Sha256Hash, Rc<Line>>>,
    counted: Rc<RefCell<Counted>>,
}

/// Which states were found not to lead to too many.
#[derive(Default)]
struct Counted {
    within: BTreeSet<Sha256Hash>,
    /// Of those that lead to no `resumes`: to how many.
    plain: BTreeMap<Sha256Hash, usize>,
}

impl<'a, S: Source> View<'a, S> {
    fn new(source: &'a S, keys: &'a Keys) -> Self {
        let (links, lines) = Default::default();
        View { source, keys, forms: Rc::default(), latest: Rc::default(), links, lines, counted: Rc::default() }
    }

    /// For a reader who took `own` before: that one stays taken, also if a branch turns up later that was not counted then.
    fn of(source: &'a S, keys: &'a Keys, own: &Sha256Hash) -> Self {
        let view = View::new(source, keys);
        view.count(own, usize::MAX);
        view
    }

    /// The same source with other keys.
    fn with<'b>(&'b self, keys: &'b Keys) -> View<'b, S> {
        let (forms, latest, counted) = (self.forms.clone(), self.latest.clone(), self.counted.clone());
        View { forms, latest, counted, ..View::new(self.source, keys) }
    }

    /// To how many states `tip` leads, itself counted, as far as they can be had; `None` if it is more than `most`. One with a
    /// number above that is as if nobody had it.
    fn count(&self, tip: &Sha256Hash, most: usize) -> Option<usize> {
        let (mut open, mut seen) = (vec![*tip], BTreeSet::new());
        // The states in order, as long as there is only one way on.
        let (mut line, mut plain, mut more) = (Vec::new(), true, 0);
        while let Some(id) = open.pop() {
            if id == self.keys.list() || seen.contains(&id) {
                continue;
            }
            if let Some(before) = self.counted.borrow().plain.get(&id).filter(|_| plain) {
                more = *before;
                break;
            }
            let Ok(form) = self.any_form(&id) else { continue };
            if usize::try_from(form.state.number).map_or(true, |number| number > most) {
                if id == *tip {
                    return None;
                }
                continue;
            }
            seen.insert(id);
            if seen.len() > most {
                return None;
            }
            line.push(id);
            plain &= form.state.resumes.is_none();
            open.extend(form.state.resumes.iter().flatten());
            open.push(form.state.previous);
        }
        let all = line.len() + more;
        if all > most {
            return None;
        }
        let mut counted = self.counted.borrow_mut();
        if plain {
            counted.plain.extend(line.iter().enumerate().map(|(at, id)| (*id, all - at)));
        }
        counted.within.extend(seen);
        Some(all)
    }

    /// Reads a state, whether its form is right or not, unless it leads to too many.
    fn form(&self, id: &Sha256Hash) -> Result<Rc<Form>, Refused> {
        let form = self.any_form(id)?;
        let within = self.counted.borrow().within.contains(id);
        if within || self.count(id, STATES_MOST).is_some() {
            Ok(form)
        } else {
            Err(Refused::TooMany(form.state.number))
        }
    }

    fn any_form(&self, id: &Sha256Hash) -> Result<Rc<Form>, Refused> {
        if let Some(form) = self.forms.borrow().get(id) {
            return Ok(form.clone());
        }
        let json = self.source.signed(id).map_err(|e| ListError::Unreadable("state", e))?;
        let json = json.ok_or(ListError::Missing("state"))?;
        let (signed, state, wrong) = match read::<State>(&json, id) {
            Ok((signed, state)) => {
                let parts = state.parts.is_power_of_two() && state.parts <= PARTS_MOST;
                let why = || Refused::Form(ListError::Unreadable("state", format!("{} parts", state.parts)));
                let wrong = (!parts).then(why);
                (signed, state, wrong)
            }
            Err(why @ ListError::Unreadable(..)) => {
                let (signed, state) = State::without_form(&json, id).ok_or(why.clone())?;
                (signed, state, Some(Refused::Form(why)))
            }
            Err(why) => return Err(why.into()),
        };
        let form = Rc::new(Form { signed, state, wrong, verified: Cell::new(false) });
        self.forms.borrow_mut().insert(*id, form.clone());
        Ok(form)
    }

    /// Checks the signature with the key that the state itself names.
    fn verify(&self, form: &Form, key: &HybridVerifyingKey) -> Result<(), Refused> {
        if !form.verified.get() {
            verify::<State>(&form.signed, key)?;
            form.verified.set(true);
        }
        Ok(())
    }

    /// Reads a state and checks what can be told from it alone and the list's keys.
    fn link(&self, id: &Sha256Hash) -> Result<Link, Refused> {
        if let Some(link) = self.links.borrow().get(id) {
            return Ok(link.clone());
        }
        let link = self.new_link(id)?;
        self.links.borrow_mut().insert(*id, link.clone());
        Ok(link)
    }

    fn new_link(&self, id: &Sha256Hash) -> Result<Link, Refused> {
        let (form, keys) = (self.form(id)?, self.keys);
        let Form { signed, state, .. } = form.as_ref();
        if state.list != keys.list() {
            return Err(ListError::Other("state").into());
        }
        let Some(place) = keys.place(signed.key()) else {
            // The id covers the device, not the key beside the event: another key there may be anybody's work.
            let named = signed.key().hex().parse().is_ok_and(|device: DeviceId| device == *signed.event().device());
            if let Some(key) = keys.void(signed.key()) {
                self.verify(&form, key)?;
                let fault = Some(Refused::VoidKey(state.number));
                return Ok(Link { form, place: 0, fault });
            }
            return Err(if named { Refused::ForeignKey(state.number) } else { ListError::Signature("state").into() });
        };
        self.verify(&form, &keys.epochs()[place].key)?;
        let fault = form.wrong.clone();
        Ok(Link { form, place, fault })
    }

    fn entries(&self, state: &State) -> Result<Listed, Refused> {
        Listed::read(self.source, &self.latest, &state.index, state.parts, state.count)
            .map_err(|e| Refused::Content(state.number, e))
    }

    /// The states that `tip` leads to by `previous`.
    fn by_previous(&self, tip: &Sha256Hash) -> Result<Rc<Line>, Refused> {
        if let Some(line) = self.lines.borrow().get(tip) {
            return Ok(line.clone());
        }
        let (mut ids, mut next) = (Vec::new(), *tip);
        while next != self.keys.list() {
            ids.push(next);
            next = self.link(&next)?.state.previous;
        }
        let line = Rc::new(Line { all: ids.iter().copied().collect(), ids });
        self.lines.borrow_mut().insert(*tip, line.clone());
        Ok(line)
    }

    /// Where a reader stands that took the state `id`: there, or, if changes of key made it void, at the last state before
    /// it that counts; `None` for the start.
    fn standing(&self, id: &Sha256Hash) -> Result<Option<Sha256Hash>, Refused> {
        let (keys, mut id) = (self.keys, *id);
        while id != keys.list() {
            let form = self.form(&id)?;
            // A key that is not there any more was one of an emergency, beaten by a planned change.
            if let Some(place) = keys.place(form.signed.key()) {
                // Damage, not a void state: going back for it would let an old copy pass as the newest.
                self.verify(&form, &keys.epochs()[place].key)?;
                let Some(next) = keys.epochs().get(place + 1) else { return Ok(Some(id)) };
                let last = next.last.expect("only the first key has none before it");
                // Whether one of them has a fault of its own is another question: the change counts all the same.
                if self.by_previous(&last)?.all.contains(&id) {
                    return Ok(Some(id));
                }
            }
            id = form.state.previous;
        }
        Ok(None)
    }
}

/// An end of a branch that leads to others or settles them.
struct Answer {
    end: Sha256Hash,
    /// What it leads to by `previous`.
    line: BTreeSet<Sha256Hash>,
    others: BTreeSet<Sha256Hash>,
    /// Whether these are all there are.
    whole: bool,
}

/// The states that lead to those asked for, and which of them count.
struct Chains<'a, S> {
    view: &'a View<'a, S>,
    keys: &'a Keys,
    links: BTreeMap<Sha256Hash, Link>,
    /// Of each state that counts, the newest one up to it whose number is divisible by 100. Of the others, the lowest
    /// fault in the chain.
    counts: BTreeMap<Sha256Hash, Result<Option<Sha256Hash>, Refused>>,
    /// States of which it cannot be told whether they count, and why. Only a lenient `read` goes on without them.
    unknown: BTreeMap<Sha256Hash, Refused>,
    /// Of some of these, the newest one up to it whose number is divisible by 100: nothing is missing down to that one.
    hundreds: BTreeMap<Sha256Hash, Sha256Hash>,
    /// States behind which something is missing, so that [`Chains::load`] fails for them, too.
    lacking: BTreeSet<Sha256Hash>,
}

impl<'a, S: Source> Chains<'a, S> {
    fn new(view: &'a View<'a, S>) -> Self {
        let (links, counts, unknown, hundreds, lacking) = Default::default();
        Chains { view, keys: view.keys, links, counts, unknown, hundreds, lacking }
    }

    /// Whether [`Chains::load`] works for `tip`. If it does not, that is remembered for all states that lead to what is
    /// missing: so always ask with the same `known`, or [`Chains::forget`] it before.
    fn loads(&mut self, tip: &Sha256Hash, known: Option<&Stood>) -> bool {
        !self.lacking.contains(tip) && self.load(tip, known).is_ok()
    }

    fn forget(&mut self) {
        self.lacking.clear();
    }

    /// Reads `tip` and all states it leads to, by `previous` and by `resumes` – or only down to `known`, which was taken
    /// before, if no contradiction was resolved after it.
    fn load(&mut self, tip: &Sha256Hash, known: Option<&Stood>) -> Result<(), Refused> {
        let read = self.read(tip, known, false);
        if read.is_err() {
            // What was read on the way to something missing leads nowhere.
            let Chains { links, counts, .. } = self;
            links.retain(|id, _| counts.contains_key(id));
        }
        read
    }

    fn read(&mut self, tip: &Sha256Hash, known: Option<&Stood>, lenient: bool) -> Result<(), Refused> {
        // Once there are branches, all is needed down to where they part.
        let (mut open, mut branches) = (vec![(*tip, false, None)], false);
        let mut from = BTreeMap::new();
        while let Some((id, end, by)) = open.pop() {
            if id == self.keys.list() || self.links.contains_key(&id) {
                continue;
            }
            let link = match self.view.link(&id) {
                // Without it, the state that names it as an end does not count.
                Err(Refused::ForeignKey(_)) if end => continue,
                Err(why) if lenient => {
                    self.unknown.insert(id, why);
                    continue;
                }
                Err(why) => {
                    // Whoever starts before `known` does not come here.
                    let mut next = by;
                    while let Some(id) = next.filter(|id| known.is_none_or(|known| known.id != *id)) {
                        self.lacking.insert(id);
                        next = from.get(&id).copied();
                    }
                    return Err(why);
                }
                Ok(link) => link,
            };
            from.extend(by.map(|by| (id, by)));
            let (previous, ends) = (link.state.previous, link.state.resumes.clone());
            self.links.insert(id, link);
            if let Some(known) = known.filter(|known| known.id == id && !branches) {
                self.counts.insert(id, Ok(hundred(&known.id, known.state())));
                break;
            }
            branches |= ends.is_some();
            open.extend(ends.into_iter().flatten().map(|end| (end, true, Some(id))));
            open.push((previous, false, Some(id)));
        }
        // What a state leads to has a lower number, or the state does not count.
        let new = self.links.iter().filter(|(id, _)| !self.counts.contains_key(id));
        let mut new: Vec<(u64, Sha256Hash)> = new.map(|(id, link)| (link.state.number, *id)).collect();
        new.sort_unstable();
        for (_, id) in new {
            let link = &self.links[&id];
            let verdict = self.judge(&id, link);
            if let Some(why) = self.unknown.get(&link.state.previous).filter(|_| verdict.is_ok()) {
                self.unknown.insert(id, why.clone());
                self.hundreds.extend(verdict.ok().flatten().map(|hundred| (id, hundred)));
                continue;
            }
            self.counts.insert(id, verdict);
        }
        Ok(())
    }

    /// Reads what `tip` leads to by `previous`, and the ends named there, as far as they can be had. A state counts unless a
    /// fault shows without those that are missing.
    fn load_line(&mut self, tip: &Sha256Hash) -> Result<(), Refused> {
        self.read(tip, None, true)?;
        let last = self.line(tip).last().map_or(*tip, |(_, link)| link.state.previous);
        if last == self.keys.list() { Ok(()) } else { Err(self.unknown[&last].clone()) }
    }

    /// Whether a state counts, when all with a lower number have been judged.
    fn judge(&self, id: &Sha256Hash, link: &Link) -> Result<Option<Sha256Hash>, Refused> {
        let (Link { place, fault, .. }, state) = (link, &link.state);
        if let Some(fault) = fault {
            return Err(fault.clone());
        }
        let (number, epochs) = (state.number, self.keys.epochs());
        let named = match &state.keys {
            Some(named) => *place > 0 && epochs[*place].ids.contains(named),
            None => *place == 0,
        };
        // Of a state before this one that cannot be judged, the number and the key may be known all the same.
        let unknown = self.unknown.contains_key(&state.previous);
        let (before, from, hundred) = if state.previous == self.keys.list() {
            (0, 0, None)
        } else if unknown {
            let previous = self.links.get(&state.previous);
            let hundred = self.hundreds.get(&state.previous).copied();
            previous.map_or((0, *place, None), |previous| (previous.state.number, previous.place, hundred))
        } else {
            let previous = &self.links[&state.previous];
            let counts = self.counts.get(&state.previous).ok_or(Refused::Number(number, previous.state.number))?;
            (previous.state.number, previous.place, counts.clone()?)
        };
        if !named {
            return Err(Refused::Keys(number));
        }
        let (highest, all) = match &state.resumes {
            None => (before, !unknown || self.links.contains_key(&state.previous)),
            Some(ends) => self.highest(ends, state, *place).ok_or(Refused::Resumes(number))?,
        };
        if if all { highest.checked_add(1) != Some(number) } else { number <= highest } {
            return Err(Refused::Number(number, highest));
        }
        // Between two keys lies exactly the state the change names – also if a key in between never signed one.
        if from > *place || epochs[from + 1..=*place].iter().any(|epoch| epoch.last != Some(state.previous)) {
            return Err(Refused::KeyOrder(number));
        }
        // Down to there nothing is missing, or no state before this one can have such a number.
        let told = !unknown || hundred.is_some() || number <= 100;
        if told && state.earlier != hundred {
            return Err(Refused::Earlier(number));
        }
        Ok(if number.is_multiple_of(100) { Some(*id) } else { hundred })
    }

    /// The highest number among the ends a state resumes, and whether all of them are here; none if they are not as they
    /// should be.
    fn highest(&self, ends: &[Sha256Hash], state: &State, place: usize) -> Option<(u64, bool)> {
        let several = (2..=ENDS_MOST).contains(&ends.len()) && BTreeSet::from_iter(ends).len() == ends.len();
        if !several || !ends.contains(&state.previous) {
            return None;
        }
        let (mut highest, mut all) = (0, true);
        for end in ends {
            let (link, unknown) = (self.links.get(end), self.unknown.contains_key(end));
            // A branch of an old key is void, and no end of anything.
            let right = link.map_or(unknown, |link| *end == state.previous || link.place == place);
            if !right || !unknown && !self.counts.get(end)?.is_ok() {
                return None;
            }
            highest = highest.max(link.map_or(0, |link| link.state.number));
            all &= !unknown;
        }
        Some((highest, all))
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

    /// The newest state up to `tip` that counts: a later one at fault hides nothing of it.
    fn newest_good(&self, tip: &Sha256Hash) -> Option<Sha256Hash> {
        let good = self.line(tip).find(|(id, _)| matches!(self.counts.get(id), Some(Ok(_))))?.0;
        (self.view.standing(&good) == Ok(Some(good))).then_some(good)
    }

    /// The ends of the branches that `tip` tells a reader at `mine` of: itself if it counts. One with a fault of the chain
    /// stands for the newest one before it that counts. And whatever the fault is: what the faulty states after the last
    /// good one were to join are branches, too.
    /// `left`: how many ends out of `resumes` are still followed.
    fn told_by(&self, tip: &Sha256Hash, mine: Option<&Stood>, left: &mut usize) -> BTreeSet<Sha256Hash> {
        let own: BTreeSet<Sha256Hash> = mine.iter().flat_map(|mine| self.line(&mine.id)).map(|(id, _)| id).collect();
        let (mut open, mut seen, mut ends) = (vec![*tip], BTreeSet::new(), BTreeSet::new());
        while let Some(id) = open.pop() {
            if !seen.insert(id) {
                continue;
            }
            ends.extend(self.newest_good(&id));
            let new: Vec<(Sha256Hash, &Link)> = self.line(&id).take_while(|(id, _)| !own.contains(id)).collect();
            // Entries are read only if something depends on it.
            let joins = new.iter().rposition(|(_, link)| link.state.resumes.is_some());
            for (id, link) in new.iter().take(joins.map_or(0, |last| last + 1)) {
                let faulty = match self.counts.get(id) {
                    Some(Err(_)) => true,
                    Some(Ok(_)) => self.content_fails(id, mine).is_some(),
                    None => false,
                };
                if !faulty {
                    break;
                }
                // A void state says nothing.
                let old = link.place + 1 < self.keys.epochs().len();
                let void =
                    matches!(link.fault, Some(Refused::VoidKey(_))) || old && self.view.standing(id) != Ok(Some(*id));
                if !void {
                    open.extend(joined(&link.state, left));
                }
            }
        }
        ends
    }

    /// Why a reader at `mine` cannot take the content of a state that counts: because of a fault, or because it is missing.
    fn content_fails(&self, id: &Sha256Hash, mine: Option<&Stood>) -> Option<Refused> {
        let before = mine.and_then(|mine| self.shared(&mine.id, id)).map(|id| self.head(&id)).transpose();
        let checked = before.and_then(|before| self.check(&self.head(id)?, before.as_ref()));
        checked.err()
    }

    /// Which of these ends answers which (protocol, 4.4).
    fn answers(&self, ends: impl Iterator<Item = Sha256Hash>, mine: Option<&Stood>) -> Vec<Answer> {
        let all: BTreeSet<Sha256Hash> = ends.collect();
        let of = |end: &Sha256Hash| {
            let mut others: BTreeSet<_> = all.iter().filter(|other| self.settles(end, other)).copied().collect();
            // Entries are read only if something depends on it.
            if others.len() < 2 && all.len() > 1 || self.content_fails(end, mine).is_some() {
                return None;
            }
            others.retain(|other| self.keeps(end, other));
            Some(Answer {
                end: *end,
                line: self.line(end).map(|(id, _)| id).collect(),
                whole: others.len() == all.len(),
                others,
            })
        };
        all.iter().filter_map(of).collect()
    }

    /// Whether the state `id` has every work of the end `other`, as far as that one's entries can be had.
    fn keeps(&self, id: &Sha256Hash, other: &Sha256Hash) -> bool {
        match (self.entries(id), self.entries(other)) {
            (Ok(new), Ok(old)) => old.gone_from(&new).is_none(),
            _ => true,
        }
    }

    /// Whether the end `other` does not hold `id` back, because another end answers it.
    fn answered(&self, answers: &[Answer], id: &Sha256Hash, other: &Sha256Hash) -> bool {
        answers.iter().any(|answer| {
            answer.others.contains(other)
                && (answer.end != *other && answer.line.contains(id) || answer.whole && self.settles(&answer.end, id))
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
    fn covers(&self, new: &Stood, other: &Sha256Hash) -> bool {
        if self.leads_to(&new.id, other) {
            return true;
        }
        let higher = self.links.get(other).is_some_and(|link| link.state.number < new.state().number);
        // Entries that nobody has cannot be waited for: one signed state without any would block for ever.
        higher
            && self.resumed(&new.id, other)
            && self.entries(other).map_or(true, |entries| entries.gone_from(&new.entries).is_none())
    }

    /// The same for a state that was only read, not taken.
    fn settles(&self, new: &Sha256Hash, other: &Sha256Hash) -> bool {
        self.leads_to(new, other)
            || self.resumed(new, other) && self.head(new).is_ok_and(|new| self.covers(&new, other))
    }

    fn entries(&self, id: &Sha256Hash) -> Result<Listed, Refused> {
        self.view.entries(&self.links.get(id).ok_or(ListError::Missing("state"))?.state)
    }

    fn head(&self, id: &Sha256Hash) -> Result<Stood, Refused> {
        Ok(Stood { id: *id, form: self.links[id].form.clone(), entries: Rc::new(self.entries(id)?) })
    }

    /// Checks the entries of `new` for a reader who stood at `before`, and against the branches of each contradiction
    /// resolved since then. Gives the ends whose entries could not be had.
    fn check(&self, new: &Stood, before: Option<&Stood>) -> Result<Vec<Sha256Hash>, Refused> {
        check_content(new, before)?;
        let number = new.state().number;
        let content = |e| Refused::Content(number, e);
        let mut unchecked = Vec::new();
        for (_, link) in self.line(&new.id).take_while(|(id, _)| before.is_none_or(|before| before.id != *id)) {
            for end in link.state.resumes.iter().flatten() {
                let entries = match self.entries(end) {
                    Ok(entries) => entries,
                    // No list at all: nobody ever took it, so it has nothing to lose.
                    Err(why) if why.breaks_a_rule() => {
                        if *end == link.state.previous
                            && let Ok(Some(before)) = readable_before(self, end)
                        {
                            // Only what is new is compared with that one: a work gone since is none of a named end.
                            let before = (link.state.number - 1, before.entries.as_ref());
                            new.entries.check_dates(number, Some(before)).map_err(content)?;
                        }
                        continue;
                    }
                    Err(_) => {
                        unchecked.push(*end);
                        continue;
                    }
                };
                if *end == link.state.previous {
                    // What came from another branch is new in the state that brought it in.
                    let before = (link.state.number - 1, &entries);
                    new.entries.check_after(number, Some(before)).map_err(content)?;
                } else if let Some(gone) = entries.gone_from(&new.entries) {
                    return Err(content(ContentError::Disappeared(gone)));
                }
            }
        }
        Ok(unchecked)
    }
}

/// Reads a state that was taken before, with its entries.
pub fn head(source: &impl Source, keys: &Keys, id: &Sha256Hash) -> Result<Head, Refused> {
    match View::of(source, keys, id).link(id)?.fault {
        Some(fault) => Err(fault),
        None => taken(source, id),
    }
}

/// To how many states `tip` leads, itself counted, as far as they can be had.
pub fn states(source: &impl Source, keys: &Keys, tip: &Sha256Hash) -> usize {
    View::new(source, keys).count(tip, usize::MAX).unwrap_or(usize::MAX)
}

/// Whether the changes of key let a state count.
pub fn stands(source: &impl Source, keys: &Keys, id: &Sha256Hash) -> bool {
    View::of(source, keys, id).standing(id).is_ok_and(|stands| stands == Some(*id))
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
/// new – but for the date, so that its keeper can go on after a clock was wrong, and for ends of joined branches that are
/// missing: whoever went back after a change of key may stand here without them. `None` if no state counts.
pub fn own(source: &impl Source, keys: &Keys, tip: &Sha256Hash) -> Result<Option<Head>, Refused> {
    let view = View::of(source, keys, tip);
    let Some(stands) = view.standing(tip)? else { return Ok(None) };
    let mut chains = Chains::new(&view);
    if chains.load(&stands, None).is_err() {
        chains.load_line(&stands)?;
    }
    chains.counts[&stands].clone()?;
    let head = chains.head(&stands)?;
    check_content(&head, None)?;
    Ok(Some(head.into_head()))
}

fn check_content(new: &Stood, before: Option<&Stood>) -> Result<(), Refused> {
    let state = new.state();
    let content = |e| Refused::Content(state.number, e);
    let before = before.map(|before| (before.state().number, before.entries.as_ref()));
    new.entries.check_after(state.number, before).map_err(content)?;
    new.entries.check_shelves(&state.shelves).map_err(content)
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
    let view = mine.map_or_else(|| View::new(source, keys), |mine| View::of(source, keys, &mine.id));
    follow_in(&mut Chains::new(&view), false, mine.map(Stood::of).as_ref(), others, tip, now_ms)
}

/// Compares each of `tips` with the reader's own state, as [`follow`] does. What they share is read and checked once: there
/// may be many branches of a list with a long history. Those that go on from it are compared with each other, too: the
/// contradiction is then between them.
pub fn follow_each(
    source: &impl Source,
    keys: &Keys,
    mine: &Head,
    tips: &[Sha256Hash],
    now_ms: u64,
) -> Vec<Result<Followed, Refused>> {
    let view = View::of(source, keys, &mine.id);
    let (mut chains, mine) = (Chains::new(&view), Stood::of(mine));
    let mut all: Vec<_> = tips.iter().map(|tip| follow_in(&mut chains, true, Some(&mine), &[], tip, now_ms)).collect();
    // Those the reader could take one by one contradict each other if they part later.
    let on: Vec<(usize, Sha256Hash, bool)> = (all.iter().enumerate())
        .filter(|(_, found)| match found {
            Ok(followed) => matches!(followed.outcome, Outcome::Taken { .. }),
            // Without its entries a state is the end of its branch all the same.
            Err(why) => why.breaks_a_rule() || matches!(why, Refused::Content(..)),
        })
        .filter_map(|(at, found)| {
            let end = chains.newest_good(&tips[at])?;
            let good = matches!(found, Ok(Followed { outcome: Outcome::Taken { head, .. }, .. }) if head.id == end);
            Some((at, end, good))
        })
        .collect();
    // One with a fault settles nothing but what it goes on from.
    let settles = |a: &Sha256Hash, good: bool, b: &Sha256Hash| {
        if good { chains.settles(a, b) } else { chains.line(a).any(|(id, _)| id == *b) }
    };
    for (nth, (one, a, a_good)) in on.iter().enumerate() {
        for (other, b, b_good) in &on[nth + 1..] {
            if a == b || settles(a, *a_good, b) || settles(b, *b_good, a) {
                continue;
            }
            let shared = chains.shared(a, b);
            for (at, other) in [(*one, tips[*other]), (*other, tips[*one])] {
                if !matches!(all[at], Ok(Followed { outcome: Outcome::Contradiction { .. }, .. })) {
                    all[at] = Ok(Followed {
                        outcome: Outcome::Contradiction { other, shared },
                        back: None,
                        missed: Vec::new(),
                    });
                }
            }
        }
    }
    all
}

/// Where a reader goes back to: the newest good state up to `tip`, and the ends joined there whose entries could not be had.
/// Good is what somebody takes who stands at the newest good state before it (protocol, 4.4). So all states are compared
/// from the oldest on, as far as there are entries. It fails if that cannot be told of one that is newer.
fn good_before<S: Source>(
    view: &View<S>,
    tip: &Sha256Hash,
    now_ms: u64,
) -> Result<Option<(Stood, Vec<Sha256Hash>)>, Refused> {
    let mut chains = Chains::new(view);
    if chains.load(tip, None).is_err() {
        chains.load_line(tip)?;
        // Behind a stranger's key nobody goes back.
        if let Some(why) = chains.unknown.values().find(|why| matches!(why, Refused::ForeignKey(_))) {
            return Err(why.clone());
        }
    }
    let line: Vec<Sha256Hash> = chains.line(tip).map(|(id, _)| id).collect();
    let (mut good, mut unclear) = (None::<(Stood, Vec<Sha256Hash>)>, None);
    for id in line.iter().rev().filter(|id| chains.counts[id].is_ok()) {
        let Form { signed, state, .. } = chains.links[id].form.as_ref();
        // Whatever its content is.
        if signed.event().time.wall_ms > now_ms.saturating_add(AHEAD_MS) {
            unclear = Some(Refused::Future(state.number));
            continue;
        }
        let checked = chains.head(id).and_then(|this| {
            let mut unchecked = chains.check(&this, good.as_ref().map(|(good, _)| good))?;
            // Whoever comes here never saw the states between, so what could not be compared there is still open.
            let before = good.iter().flat_map(|(_, before)| before).filter(|end| !unchecked.contains(end));
            let before: Vec<_> = before.copied().collect();
            unchecked.extend(before);
            Ok((this, unchecked))
        });
        match checked {
            Ok(this) => (good, unclear) = (Some(this), None),
            Err(why) if why.breaks_a_rule() => {}
            Err(why) => unclear = Some(why),
        }
    }
    unclear.map_or(Ok(good), Err)
}

/// The newest state before `id` that counts and whose entries make a list.
fn readable_before<S: Source>(chains: &Chains<S>, id: &Sha256Hash) -> Result<Option<Stood>, Refused> {
    for (before, _) in chains.line(id).skip(1).filter(|(id, _)| chains.counts.get(id).is_none_or(Result::is_ok)) {
        match chains.head(&before) {
            Err(why) if why.breaks_a_rule() => {}
            found => return found.map(Some),
        }
    }
    Ok(None)
}

/// Two changes of key contradict each other: whoever has a state of the keys before goes to what the states of all of them
/// go on from, forward or back. Whoever has one of the new keys stays.
fn in_dispute<S: Source>(view: &View<S>, mine: &Stood, now_ms: u64) -> Result<Followed, Refused> {
    let (keys, signer) = (view.keys, mine.form.signed.key());
    let stays = Followed { outcome: Outcome::Refused(Refused::KeysDisputed), back: None, missed: Vec::new() };
    if keys.place(signer).is_none() && keys.void(signer).is_none() {
        return Ok(stays);
    }
    // What is missing shows nothing.
    let Ok(before) = before_dispute(view) else { return Ok(stays) };
    let Some(before) = before else { return Ok(Followed { back: Some(None), ..stays }) };
    let undisputed = keys.undisputed();
    let undisputed = view.with(&undisputed);
    let Ok(good) = good_before(&undisputed, &before, now_ms) else { return Ok(stays) };
    let Some((good, unchecked)) = good else { return Ok(Followed { back: Some(None), ..stays }) };
    if good.id == mine.id {
        return Ok(stays);
    }
    let (Ok(own), Ok(line)) = (view.by_previous(&mine.id), view.by_previous(&good.id)) else {
        return Ok(stays);
    };
    if own.all.contains(&good.id) {
        return Ok(Followed { back: Some(Some(Box::new(good.into_head()))), missed: unchecked, ..stays });
    }
    // Whoever stands below goes on to it. Whoever stands on a branch goes back to where it parts first.
    let back = if line.all.contains(&mine.id) {
        None
    } else {
        match own.ids.iter().find(|id| line.all.contains(id)) {
            None => Some(None),
            Some(id) => match good_before(&undisputed, id, now_ms) {
                Ok(base) => Some(base.map(|(base, _)| Box::new(base.into_head()))),
                Err(_) => return Ok(stays),
            },
        }
    };
    let passed = Some(Refused::KeysDisputed);
    Ok(Followed {
        outcome: Outcome::Taken { head: Box::new(good.into_head()), passed, unchecked, apart: None },
        back,
        missed: Vec::new(),
    })
}

/// The newest state that the states of all changes of key in dispute go on from: what stood before stays valid.
fn before_dispute<S: Source>(view: &View<S>) -> Result<Option<Sha256Hash>, Refused> {
    let mut shared: Option<Vec<Sha256Hash>> = None;
    for id in &view.keys.disputed {
        const WHAT: &str = "change of key";
        let json = view.source.signed(id).map_err(|e| ListError::Unreadable(WHAT, e))?;
        let json = json.ok_or(ListError::Missing(WHAT))?;
        let line = view.by_previous(&read::<KeyChange>(&json, id)?.1.last)?;
        shared = Some(match shared {
            None => line.ids.clone(),
            Some(before) => before.into_iter().filter(|id| line.all.contains(id)).collect(),
        });
    }
    Ok(shared.and_then(|line| line.first().copied()))
}

/// `whole`: the states are only compared, and nothing is taken instead of `tip`. Every chain is read down to its start, so
/// that `chains` can be used again.
fn follow_in<S: Source>(
    chains: &mut Chains<S>,
    whole: bool,
    mine: Option<&Stood>,
    others: &[Sha256Hash],
    tip: &Sha256Hash,
    now_ms: u64,
) -> Result<Followed, Refused> {
    let (view, keys) = (chains.view, chains.keys);
    if !keys.disputed.is_empty() {
        if let Some(mine) = mine {
            return if whole { Err(Refused::KeysDisputed) } else { in_dispute(view, mine, now_ms) };
        }
        // Whoever has nothing yet takes what stood before.
        let Some(before) = before_dispute(view)? else { return Err(Refused::KeysDisputed) };
        let good = good_before(&view.with(&keys.undisputed()), &before, now_ms)?;
        let Some((head, unchecked)) = good else { return Err(Refused::KeysDisputed) };
        let passed = Some(Refused::KeysDisputed);
        let outcome = Outcome::Taken { head: Box::new(head.into_head()), passed, unchecked, apart: None };
        return Ok(Followed { outcome, back: None, missed: Vec::new() });
    }
    let mut base = mine.cloned();
    let (mut back, mut missed) = (None, Vec::new());
    if let Some(own) = mine {
        let stands = view.standing(&own.id)?;
        if stands != Some(own.id) {
            // The newest change of key says where to, also if the reader never took that state (protocol, 4.4).
            let last = keys.newest().last.filter(|last| *last != keys.list());
            let good = match last.or(stands) {
                Some(id) => good_before(view, &id, now_ms)?,
                None => None,
            };
            (base, missed) = good.map_or_else(Default::default, |(good, unchecked)| (Some(good), unchecked));
            back = Some(base.clone().map(|base| Box::new(base.into_head())));
        }
    }
    // Whatever the source has to say: the own state does not count any more.
    match follow_from(chains, whole, base, others, tip, now_ms) {
        Ok(outcome) => Ok(Followed { outcome, back, missed }),
        Err(why) if back.is_some() && !whole => Ok(Followed { outcome: Outcome::Refused(why), back, missed }),
        Err(why) => Err(why),
    }
}

/// What [`reach`] found: the newest state that counts, or is void, and the faulty ones after it. `at` is the list if all are
/// faulty.
struct Reached {
    at: Sha256Hash,
    void: bool,
    passed: Option<Refused>,
    faulty: Vec<State>,
}

/// Loads `tip`. If something behind it is missing, it goes on from the newest state before it that counts, as long as each one
/// after that has a fault whatever the missing object says. `content` says whether faults of the content matter, and where the
/// reader stands: the end of a branch stays one with such a fault.
fn reach<S: Source>(
    chains: &mut Chains<S>,
    tip: &Sha256Hash,
    known: Option<&Stood>,
    now_ms: u64,
    void: impl Fn(&Sha256Hash, &Link) -> Result<bool, Refused>,
    content: Option<Option<&Stood>>,
) -> Result<Reached, Refused> {
    let mut reached = Reached { at: *tip, void: false, passed: None, faulty: Vec::new() };
    chains.forget();
    let Err(missing) = chains.load(tip, known) else { return Ok(reached) };
    let mut shown = Chains::new(chains.view);
    if shown.read(tip, None, true).is_err() {
        return Err(missing);
    }
    // The own state, as long as it lies before the one looked at.
    let mut base = content.flatten().filter(|base| shown.line(tip).any(|(id, _)| id == base.id));
    for (id, link) in shown.line(tip) {
        reached.at = id;
        reached.void = void(&id, link)?;
        if reached.void {
            return Ok(reached);
        }
        let fault = match (shown.counts.get(&id), content) {
            (Some(Err(why)), _) => Some(why.clone()),
            (_, Some(_)) if !chains.loads(&id, known) => {
                let checked = shown.head(&id).and_then(|this| shown.check(&this, base));
                let ahead = link.signed.event().time.wall_ms > now_ms.saturating_add(AHEAD_MS);
                checked.err().filter(|why| why.breaks_a_rule() && !ahead)
            }
            _ => None,
        };
        let Some(why) = fault else {
            // Nothing may be missing behind the one that is to be taken.
            return chains.load(&id, known).map(|()| reached).map_err(|_| missing);
        };
        reached.passed.get_or_insert(why);
        reached.faulty.push(link.state.clone());
        base = base.filter(|base| base.id != id);
    }
    if shown.links.get(&reached.at).is_none_or(|first| first.state.previous != chains.keys.list()) {
        return Err(missing);
    }
    reached.at = chains.keys.list();
    Ok(reached)
}

/// The ends that faulty states name, which could not be loaded, and so on. An error if one of them cannot be judged: then nobody
/// can say what is a branch. Void ones are none.
fn named_by<S: Source>(
    chains: &mut Chains<S>,
    faulty: &[State],
    now_ms: u64,
    void: impl Fn(&Sha256Hash, &Link) -> Result<bool, Refused>,
) -> Result<Vec<Sha256Hash>, Refused> {
    let mut left = ENDS_MOST;
    let mut open: Vec<Sha256Hash> = faulty.iter().flat_map(|state| joined(state, &mut left)).collect();
    let (mut seen, mut ends) = (BTreeSet::new(), Vec::new());
    while let Some(end) = open.pop() {
        if end == chains.keys.list() || !seen.insert(end) {
            continue;
        }
        match chains.view.link(&end) {
            Err(Refused::ForeignKey(_)) => continue,
            Err(why) => return Err(why),
            Ok(link) if void(&end, &link)? => continue,
            Ok(_) => {}
        }
        let reached = reach(chains, &end, None, now_ms, &void, None)?;
        open.extend(reached.faulty.iter().flat_map(|state| joined(state, &mut left)));
        if !reached.void && reached.at != chains.keys.list() {
            ends.push(reached.at);
        }
    }
    Ok(ends)
}

/// The same for a reader whose own state `base` counts.
fn follow_from<S: Source>(
    chains: &mut Chains<S>,
    whole: bool,
    base: Option<Stood>,
    others: &[Sha256Hash],
    tip: &Sha256Hash,
    now_ms: u64,
) -> Result<Outcome, Refused> {
    let (view, keys) = (chains.view, chains.keys);
    if base.as_ref().is_some_and(|base| base.id == *tip) {
        return Ok(Outcome::Same);
    }
    let old = |place: usize| place + 1 < keys.epochs().len();
    let first = view.link(tip)?;
    let void = |id: &Sha256Hash, link: &Link| -> Result<bool, Refused> {
        let beaten = matches!(link.fault, Some(Refused::VoidKey(_)));
        // What lies before it makes no difference, and may be missing.
        let left = |last: &Sha256Hash| view.by_previous(last).map(|line| !line.all.contains(id));
        let last = keys.epochs().get(link.place + 1).and_then(|next| next.last.as_ref());
        Ok(beaten || last.map_or(Ok(false), left)?)
    };
    let known = base.as_ref().filter(|_| others.is_empty() && !whole);
    let mut reached = Reached { at: *tip, void: void(tip, &first)?, passed: None, faulty: Vec::new() };
    if whole {
        chains.load(tip, None)?;
    } else if !reached.void {
        reached = reach(chains, tip, known, now_ms, void, Some(base.as_ref()))?;
    }
    let mut is_void = reached.void;
    if !is_void {
        // The same if it has a fault, and such a state comes before a good one.
        for (id, link) in chains.line(&reached.at).filter(|_| !whole) {
            is_void = void(&id, link)?;
            if is_void || chains.counts[&id].is_ok() {
                break;
            }
        }
    }
    if is_void && !whole && keys.epochs().len() == 1 {
        // No change counts, so none says where to go on.
        return Err(Refused::VoidKey(first.state.number));
    }
    // What stands instead of a void state is the one the newest change of key names.
    let instead = keys.newest().last.filter(|last| is_void && !whole && *last != keys.list());
    if is_void && instead.is_none() || instead.is_some() && instead == base.as_ref().map(|base| base.id) {
        return Ok(Outcome::Behind);
    }
    // To find where branches part, all of them are needed down to there.
    if let Some(instead) = &instead {
        reached = reach(chains, instead, known, now_ms, void, Some(base.as_ref()))?;
        if reached.void {
            return Ok(Outcome::Behind);
        }
    }
    if let Some(why) = reached.passed.clone().filter(|_| reached.at == keys.list()) {
        return Err(why);
    }
    // Whoever has nothing yet takes one branch, whatever others there are.
    let missed = if base.is_some() { named_by(chains, &reached.faulty, now_ms, void)? } else { Vec::new() };
    let tip = &reached.at;
    for other in others {
        chains.load(other, None)?;
    }

    // The newest state that counts, and why those after it do not.
    let mut passed = reached.passed.clone().or_else(|| chains.counts[tip].clone().err());
    let mut top = chains.line(tip).find(|(id, _)| chains.counts[id].is_ok()).map(|(id, _)| id);
    if let Some(id) = top.filter(|id| old(chains.links[id].place)) {
        top = view.standing(&id)?;
    }
    let behind = |passed: Option<Refused>| passed.map_or_else(|| Ok(Outcome::Behind), Err);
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
            return Ok(Outcome::Contradiction { other: top, shared });
        }
        before = match shared {
            Some(id) => good_before(view, &id, now_ms)?.map(|(good, _)| good),
            None => None,
        };
    }

    // The ends of all branches the reader knows, and of those that a refused state was to join. Whoever stands before they
    // part takes none of them, but what all of them lead to.
    let left = Cell::new(ENDS_MOST);
    let told = |end: &Sha256Hash| {
        let mut most = left.get();
        let ends = chains.told_by(end, base.as_ref(), &mut most);
        left.set(most);
        ends
    };
    let named = |state: &State| -> Vec<Sha256Hash> {
        if base.is_none() || whole {
            return Vec::new();
        }
        let mut most = left.get();
        let ends: Vec<Sha256Hash> = joined(state, &mut most).collect();
        left.set(most);
        ends.iter().flat_map(told).collect()
    };
    let faulty = chains.line(tip).take_while(|(id, _)| chains.counts[id].is_err());
    let mut ends: Vec<Sha256Hash> = others.iter().flat_map(told).collect();
    ends.extend(missed.iter().flat_map(told));
    ends.extend(faulty.flat_map(|(_, link)| named(&link.state)));
    // What the own state goes on from is no branch.
    let own: BTreeSet<Sha256Hash> = base.iter().flat_map(|base| chains.line(&base.id)).map(|(id, _)| id).collect();
    ends.retain(|end| !own.contains(end));
    let (mut apart, mut answers) = (None, None);
    let line: Vec<Sha256Hash> = chains.line(&top).map(|(id, _)| id).collect();
    for id in line.iter().take_while(|id| before.as_ref().is_none_or(|before| before.id != **id)) {
        let contradiction = |other, branch| Outcome::Contradiction { other, shared: chains.shared(id, branch) };
        if let Some(own) = parted.as_ref().filter(|own| !chains.resumed(id, own)) {
            return Ok(contradiction(top, own));
        }
        // What a branch leads to by `previous` is no entry from a branch. All others have to be settled. Two resolutions of
        // the same contradiction lead to both of its branches: what is taken must not depend on which one is seen first.
        let goes_on = |end: &Sha256Hash| chains.line(end).any(|(before, _)| before == *id);
        let mut settled: Vec<&Sha256Hash> = ends.iter().filter(|end| !goes_on(end)).collect();
        if settled.iter().any(|end| !chains.settles(id, end)) {
            let answers =
                answers.get_or_insert_with(|| chains.answers(ends.iter().copied().chain([top]), base.as_ref()));
            settled.retain(|end| chains.resumed(id, end) || !chains.answered(answers, id, end));
        } else {
            // All of them stand in one line: that is no contradiction, and this state is like any newer one.
            settled.retain(|end| !chains.line(id).any(|(before, _)| before == **end));
        }
        if let Some(end) = settled.iter().find(|end| !chains.resumed(id, end)) {
            apart.get_or_insert((**end, contradiction(**end, end)));
            continue;
        }
        // A later state repairs the date of those before it. But nobody goes back for it: else a thief could put states for
        // months to come on one stick, and a reader would take one after the other (protocol, 4.5, rule 2).
        let Form { signed, state, .. } = chains.links[id].form.as_ref();
        if signed.event().time.wall_ms > now_ms.saturating_add(AHEAD_MS) {
            return Err(Refused::Future(state.number));
        }
        let checked = chains.head(id).and_then(|new| {
            if let Some(own) = parted.as_ref().filter(|own| !chains.covers(&new, own)) {
                return Ok(Err((top, contradiction(top, own))));
            }
            let held = |end: &&&Sha256Hash| {
                !chains.covers(&new, end) && !answers.as_ref().is_some_and(|all| chains.answered(all, id, end))
            };
            if let Some(end) = settled.iter().find(held) {
                return Ok(Err((**end, contradiction(**end, end))));
            }
            let mut unchecked = chains.check(&new, before.as_ref())?;
            // That an end leads to a branch says nothing about whether that end still had all of its works.
            for branch in parted.iter().chain(settled) {
                match chains.entries(branch) {
                    Ok(entries) => {
                        if let Some(gone) = entries.gone_from(&new.entries) {
                            return Err(Refused::Content(new.state().number, ContentError::Disappeared(gone)));
                        }
                    }
                    Err(_) if unchecked.contains(branch) => {}
                    Err(why) if why.breaks_a_rule() => {}
                    Err(_) => unchecked.push(*branch),
                }
            }
            Ok(Ok((new, unchecked)))
        });
        match checked {
            Ok(Ok((new, unchecked))) => {
                let apart = apart.map(|(end, _)| end);
                return Ok(Outcome::Taken { head: Box::new(new.into_head()), passed, unchecked, apart });
            }
            Ok(Err(found)) => {
                apart.get_or_insert(found);
            }
            Err(why) if why.breaks_a_rule() => {
                ends.extend(named(state).into_iter().filter(|end| !own.contains(end)));
                answers = None;
                passed = passed.or(Some(why));
            }
            Err(why) => return Err(why),
        }
    }
    apart.map_or_else(|| behind(passed), |(_, contradiction)| Ok(contradiction))
}

/// The ids in `resumes`, as long as more may be followed.
fn joined(state: &State, left: &mut usize) -> impl Iterator<Item = Sha256Hash> + use<> {
    let ends: Vec<Sha256Hash> = state.resumes.iter().flatten().take(*left).copied().collect();
    *left -= ends.len();
    ends.into_iter()
}

/// The ends of the branches that these states tell a reader at `mine` of: one with a fault of the chain stands for the newest
/// one before it that counts, and one with any fault for the branches it was to join as well. So does one of which that
/// cannot be told, because something it leads to is missing.
pub fn told_by(source: &impl Source, keys: &Keys, mine: &Head, states: &BTreeSet<Sha256Hash>) -> BTreeSet<Sha256Hash> {
    let view = View::of(source, keys, &mine.id);
    let (mut chains, mine) = (Chains::new(&view), &Stood::of(mine));
    // If something of it is missing, the faults of the chain can still be told.
    let _ = chains.load(&mine.id, None);
    let (mut open, mut left) = (Vec::from_iter(states.iter().copied()), ENDS_MOST);
    let (mut seen, mut ends) = (BTreeSet::new(), BTreeSet::new());
    while let Some(tip) = open.pop() {
        if !seen.insert(tip) {
            continue;
        }
        if chains.loads(&tip, None) {
            ends.extend(chains.told_by(&tip, Some(mine), &mut left));
            continue;
        }
        // Up to where can it be told?
        let (mut line, mut at, mut whole) = (Vec::new(), tip, true);
        while at != keys.list() && at != mine.id && !chains.links.contains_key(&at) {
            match view.link(&at) {
                Ok(link) if line.is_empty() && link.place + 1 < keys.epochs().len() => break,
                Ok(Link { fault: Some(Refused::VoidKey(_)), .. }) if line.is_empty() => break,
                Ok(link) => {
                    line.push((at, link.state.clone()));
                    at = link.state.previous;
                }
                Err(_) => {
                    whole = false;
                    break;
                }
            }
        }
        let mut good = (whole && at != keys.list()).then_some(at);
        while let Some((id, state)) = line.pop() {
            whole = whole && (state.resumes.is_none() || chains.loads(&id, None));
            if whole {
                good = Some(id);
            } else {
                open.extend(joined(&state, &mut left));
            }
        }
        open.extend(good.filter(|good| *good != mine.id));
    }
    ends
}

/// Those of `all` that lead to one of `ends` or settle it: [`follow`] has to know them, too, though they contradict nothing.
pub fn answering(source: &impl Source, keys: &Keys, ends: &[Sha256Hash], all: &[Sha256Hash]) -> Vec<Sha256Hash> {
    let view = View::new(source, keys);
    let mut chains = Chains::new(&view);
    let mut there = |ids: &[Sha256Hash]| -> Vec<Sha256Hash> {
        ids.iter().filter(|id| chains.load(id, None).is_ok()).copied().collect()
    };
    let (ends, all) = (there(ends), there(all));
    let answers = |one: &Sha256Hash| !ends.contains(one) && ends.iter().any(|end| chains.settles(one, end));
    all.into_iter().filter(answers).collect()
}

/// The ends of the branches these states stand in, with their numbers: those that none of the others leads to.
pub fn ends(source: &impl Source, keys: &Keys, states: &[Sha256Hash]) -> Result<Vec<(Sha256Hash, u64)>, Refused> {
    let view = View::new(source, keys);
    let mut chains = Chains::new(&view);
    for id in states {
        chains.load(id, None)?;
        chains.counts[id].clone()?;
    }
    let led_to = |id| states.iter().any(|other| other != id && chains.leads_to(other, id));
    let ends: BTreeSet<&Sha256Hash> = states.iter().filter(|id| !led_to(id)).collect();
    Ok(ends.into_iter().map(|id| (*id, chains.links[id].state.number)).collect())
}
