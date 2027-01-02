// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a reader takes over and what it refuses, played through with a keeper, a thief and a stale copy.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};

use kernoid_core::{
    Bytes, Sha256Hash,
    log::{Clock, Event},
};
use kernoid_crypt::{
    pq::HybridKeys,
    signed::{Signed, device_of},
};
use neforgeso_core::{
    Source,
    catalogue::{Catalogue, Class, ContentError, Entry, Right},
    follow::{Followed, Head, Outcome, Refused, follow, head, own, states, told_by},
    keys::Keys,
    list::{ListError, Published, State, change_key, found, publish},
};
use serde_json::{Map, Value, json};

const NOW: u64 = 1_800_000_000_000;

#[derive(Default, Clone)]
struct Memory(BTreeMap<Sha256Hash, Vec<u8>>);

impl Source for Memory {
    fn signed(&self, id: &Sha256Hash) -> Result<Option<Vec<u8>>, String> {
        Ok(self.0.get(id).cloned())
    }
    fn bytes(&self, hash: &Sha256Hash) -> Result<Option<Vec<u8>>, String> {
        Ok(self.0.get(hash).cloned())
    }
}

impl Memory {
    fn keep(&mut self, signed: &Signed) -> Sha256Hash {
        self.0.insert(signed.id(), signed.to_canonical());
        signed.id()
    }
}

fn keys(seed: u8) -> HybridKeys {
    HybridKeys::from_seed(neforgeso_core::DOMAIN, [seed; 32])
}

fn entry(name: &str) -> Entry {
    Entry {
        work: Sha256Hash::of(name.as_bytes()),
        title: name.into(),
        by: vec![],
        lang: vec![],
        made: None,
        kind: "text".into(),
        stage: None,
        size: 1000,
        class: Class::Text,
        changed: 0,
        rights: vec![Right { place: "*".into(), status: "public-domain".into(), since: None, more: Map::new() }],
        more: Map::new(),
    }
}

fn works(names: &[&str]) -> Catalogue {
    Catalogue { entries: names.iter().map(|n| entry(n)).map(|e| (e.work, e)).collect() }
}

/// A list with the seeds 1 (key) and 2 (recovery).
struct World {
    all: Memory,
    founding: Signed,
    changes: Vec<Sha256Hash>,
}

impl World {
    fn new() -> Self {
        let mut all = Memory::default();
        let founding = found(&keys(1), keys(2).verifying(), "Test", NOW);
        all.keep(&founding);
        World { all, founding, changes: vec![] }
    }

    fn keys(&self) -> Keys {
        self.keys_final(&[])
    }

    /// The keys for a reader for whom these changes are final.
    fn keys_final(&self, finals: &[Sha256Hash]) -> Keys {
        let finals = finals.iter().copied().collect();
        Keys::read(&self.all, &self.founding.id(), &self.changes, &finals).unwrap().2
    }

    fn keep(&mut self, published: Published) -> Head {
        self.all.keep(&published.signed);
        for bytes in published.parts.parts.iter().chain([&published.parts.index]) {
            self.all.0.insert(Sha256Hash::of(bytes), bytes.clone());
        }
        published.head
    }

    fn publish(&mut self, seed: u8, head: Option<&Head>, names: &[&str]) -> Head {
        let published = publish(&keys(seed), &self.keys(), &self.founding, head, &[], works(names), NOW);
        self.keep(published)
    }

    /// A state that resolves a contradiction, going on from `head`.
    fn join(&mut self, head: &Head, others: &[&Head], names: &[&str]) -> Head {
        let others: Vec<_> = others.iter().map(|other| (other.id, other.state.number)).collect();
        let published = publish(&keys(1), &self.keys(), &self.founding, Some(head), &others, works(names), NOW);
        self.keep(published)
    }

    fn follow_knowing(&self, mine: &Head, others: &[Sha256Hash], tip: &Head) -> Outcome {
        follow(&self.all, &self.keys(), Some(mine), others, &tip.id, NOW).unwrap().outcome
    }

    /// A state as nobody should sign it, with `change` applied.
    fn forge(&mut self, seed: u8, head: &Head, entries: &Catalogue, change: impl FnOnce(&mut State)) -> Sha256Hash {
        let parts = entries.to_parts();
        for bytes in parts.parts.iter().chain([&parts.index]) {
            self.all.0.insert(Sha256Hash::of(bytes), bytes.clone());
        }
        let mut state = State {
            number: head.state.number + 1,
            previous: head.id,
            earlier: None,
            count: entries.entries.len() as u64,
            parts: parts.parts.len() as u64,
            index: Sha256Hash::of(&parts.index),
            ..head.state.clone()
        };
        change(&mut state);
        self.sign(seed, &state, NOW)
    }

    fn sign(&mut self, seed: u8, state: &State, now: u64) -> Sha256Hash {
        let keys = keys(seed);
        let time = Clock::new(device_of(keys.verifying())).now(now);
        let event = Event::new(time, 1, None, state).unwrap();
        self.all.keep(&Signed::sign(event, &keys).unwrap())
    }

    /// Seeds: the recovery key that signs, the current key if it does, the new key, the new recovery key.
    fn change(&mut self, recovery: u8, current: Option<u8>, new: u8, next: u8, last: Option<&Head>) -> Sha256Hash {
        self.change_after(&self.keys(), recovery, current, new, next, last)
    }

    fn change_after(
        &mut self,
        after: &Keys,
        recovery: u8,
        current: Option<u8>,
        new: u8,
        next: u8,
        last: Option<&Head>,
    ) -> Sha256Hash {
        let (new, next) = (keys(new), keys(next));
        let current = current.map(keys);
        let pair = (new.verifying(), next.verifying());
        let id = self.all.keep(&change_key(
            after.list(),
            after.newest(),
            &keys(recovery),
            current.as_ref(),
            pair,
            last.map(|head| head.id),
            NOW,
        ));
        self.changes.push(id);
        id
    }

    /// The change from the seeds 1 and 2 to 3 and 4, signed at another time.
    fn keep_change(&mut self, after: &Keys, now: u64, last: Option<&Head>) -> Sha256Hash {
        let (new, next) = (keys(3), keys(4));
        let pair = (new.verifying(), next.verifying());
        let last = last.map(|head| head.id);
        self.all.keep(&change_key(after.list(), after.newest(), &keys(2), Some(&keys(1)), pair, last, now))
    }

    fn follow(&self, mine: Option<&Head>, tip: &Sha256Hash) -> Result<Followed, Refused> {
        follow(&self.all, &self.keys(), mine, &[], tip, NOW)
    }

    fn take(&self, mine: Option<&Head>, tip: &Sha256Hash) -> Head {
        match self.follow(mine, tip).unwrap().outcome {
            Outcome::Taken { head, .. } => *head,
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn a_reader_goes_on_and_never_back() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a"]);
    let two = w.publish(1, Some(&one), &["a", "b"]);
    let three = w.publish(1, Some(&two), &["a", "b", "c"]);
    assert_eq!(w.take(None, &three.id), three);
    assert_eq!(w.take(Some(&one), &three.id), three);
    assert_eq!(w.follow(Some(&three), &three.id).unwrap().outcome, Outcome::Same);
    assert_eq!(w.follow(Some(&three), &one.id).unwrap().outcome, Outcome::Behind);
    // What was there keeps its numbers.
    let changed: Vec<u64> = ["a", "b", "c"].map(|n| three.entries.entries[&entry(n).work].changed).into();
    assert_eq!(changed, [1, 2, 3]);
}

#[test]
fn earlier_names_the_last_hundredth() {
    let mut w = World::new();
    let mut heads: Vec<Head> = vec![];
    for _ in 0..202 {
        let next = w.publish(1, heads.last(), &["a"]);
        heads.push(next);
    }
    assert_eq!(heads[99].state.earlier, None);
    assert_eq!(heads[100].state.earlier, Some(heads[99].id));
    assert_eq!(heads[199].state.earlier, Some(heads[99].id));
    assert_eq!(heads[200].state.earlier, Some(heads[199].id));
    assert_eq!(w.take(Some(&heads[150]), &heads[201].id), heads[201]);
    let wrong = w.forge(1, &heads[201], &heads[201].entries.clone(), |s| s.earlier = Some(heads[99].id));
    assert!(w.follow(Some(&heads[201]), &wrong) == Err(Refused::Earlier(203)));
}

#[test]
fn wrong_states_are_refused() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a", "b"]);
    let good = one.entries.clone();

    let foreign = w.forge(9, &one, &good, |_| ());
    assert_eq!(w.follow(Some(&one), &foreign), Err(Refused::ForeignKey(2)));
    let skipped = w.forge(1, &one, &good, |s| s.number = 3);
    assert_eq!(w.follow(Some(&one), &skipped), Err(Refused::Number(3, 1)));
    let not_first = w.forge(1, &one, &good, |s| s.previous = s.list);
    assert_eq!(w.follow(None, &not_first), Err(Refused::Number(2, 0)));
    let miscounted = w.forge(1, &one, &good, |s| s.count = 3);
    assert!(matches!(w.follow(Some(&one), &miscounted), Err(Refused::Content(2, ContentError::Form(_)))));
    let shelves = w.forge(1, &one, &good, |s| s.shelves = BTreeMap::from([(Class::Text, 1)]));
    assert_eq!(w.follow(Some(&one), &shelves), Err(Refused::Content(2, ContentError::Shelves(Class::Text))));
    for ends in [vec![], vec![one.id], vec![one.id, one.id], vec![one.id, w.founding.id()]] {
        let resumes = w.forge(1, &one, &good, |s| s.resumes = Some(ends));
        assert_eq!(w.follow(Some(&one), &resumes), Err(Refused::Resumes(2)));
    }

    let late = State { number: 2, previous: one.id, ..one.state.clone() };
    let late = w.sign(1, &late, NOW + 25 * 3_600_000);
    assert_eq!(w.follow(Some(&one), &late), Err(Refused::Future(2)));

    // The signature of another object under this id.
    let mut swapped = w.all.clone();
    swapped.0.insert(foreign, w.all.0[&one.id].clone());
    assert_eq!(
        follow(&swapped, &w.keys(), Some(&one), &[], &foreign, NOW),
        Err(Refused::List(ListError::Other("state")))
    );
}

#[test]
fn wrong_entries_are_refused() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a", "b"]);
    let two = w.publish(1, Some(&one), &["a", "b"]);
    let refused = |w: &mut World, entries: &Catalogue| {
        let id = w.forge(1, &two, entries, |_| ());
        match w.follow(Some(&two), &id) {
            Err(Refused::Content(3, why)) => Some(why),
            Ok(_) => None,
            other => panic!("{other:?}"),
        }
    };
    let (a, c) = (entry("a").work, entry("c").work);

    let mut gone = two.entries.clone();
    gone.entries.remove(&a);
    assert_eq!(refused(&mut w, &gone), Some(ContentError::Disappeared(a)));

    for (changed, since, why) in [
        (3, 3, None),
        (2, 3, Some(ContentError::Backdated(c))),
        (4, 3, Some(ContentError::Backdated(c))),
        (3, 1, Some(ContentError::RightsBackdated(c))),
    ] {
        let mut new = two.entries.clone();
        let mut entry = Entry { changed, ..entry("c") };
        entry.rights[0].since = Some(since);
        new.entries.insert(c, entry);
        assert_eq!(refused(&mut w, &new), why, "{changed} {since}");
    }

    let mut other_class = two.entries.clone();
    let large = other_class.entries.get_mut(&a).unwrap();
    (large.class, large.size) = (Class::Large, (64 << 20) + 1);
    assert_eq!(refused(&mut w, &other_class), Some(ContentError::Backdated(a)));
    other_class.entries.get_mut(&a).unwrap().changed = 3;
    assert_eq!(refused(&mut w, &other_class), None);

    // Neither number may be lowered.
    let b = entry("b").work;
    for (changed, since, why) in [(1, 1, ContentError::Backdated(b)), (2, 1, ContentError::RightsBackdated(b))] {
        let mut three = works(&["a", "b"]);
        three.renew(2, None);
        let old = w.forge(1, &one, &three, |_| ());
        let old = neforgeso_core::follow::head(&w.all, &w.keys(), &old).unwrap();
        let entry = three.entries.get_mut(&b).unwrap();
        (entry.changed, entry.rights[0].since) = (changed, Some(since));
        let lowered = w.forge(1, &old, &three, |_| ());
        assert_eq!(w.follow(Some(&old), &lowered), Err(Refused::Content(3, why)));
    }

    // Corrections are free, and members nobody knows yet are kept.
    let mut corrected = two.entries.clone();
    let entry = corrected.entries.get_mut(&a).unwrap();
    entry.title = "A, corrected".into();
    entry.more.insert("later".into(), true.into());
    assert_eq!(refused(&mut w, &corrected), None);
    let id = w.forge(1, &two, &corrected, |_| ());
    assert_eq!(w.take(Some(&two), &id).entries, corrected);
}

/// Whoever skipped a faulty state may take the one that repairs it.
#[test]
fn a_fault_can_be_repaired() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a", "b"]);
    let mut gone = one.entries.clone();
    gone.entries.remove(&entry("a").work);
    let two = w.forge(1, &one, &gone, |_| ());
    assert!(w.follow(Some(&one), &two).is_err());
    let faulty = neforgeso_core::follow::head(&w.all, &w.keys(), &two).unwrap();
    let three = w.forge(1, &faulty, &one.entries, |_| ());
    assert_eq!(w.take(Some(&one), &three).state.number, 3);
}

#[test]
fn a_second_branch_is_a_contradiction() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a"]);
    let two = w.publish(1, Some(&one), &["a", "b"]);
    let other = w.publish(1, Some(&one), &["a", "c"]);
    let longer = w.publish(1, Some(&other), &["a", "c", "d"]);
    for tip in [&other, &longer] {
        let found = w.follow(Some(&two), &tip.id).unwrap();
        assert_eq!(found.outcome, Outcome::Contradiction { other: tip.id, shared: Some(one.id) });
    }
    let first = w.publish(1, None, &["z"]);
    let found = w.follow(Some(&two), &first.id).unwrap();
    assert_eq!(found.outcome, Outcome::Contradiction { other: first.id, shared: None });
}

fn taken(followed: Followed) -> (Head, Option<Refused>) {
    match followed.outcome {
        Outcome::Taken { head, passed, unchecked, apart: None } if unchecked.is_empty() => (*head, passed),
        other => panic!("{other:?}"),
    }
}

/// One slip of the keeper must not shut out everybody who comes new.
#[test]
fn the_newest_state_that_breaks_no_rule_is_taken() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a", "b"]);
    let two = w.publish(1, Some(&one), &["a", "b", "c"]);
    let shelves = BTreeMap::from([(Class::Text, 1)]);
    let three = w.forge(1, &two, &two.entries, |s| s.shelves = shelves);
    let why = Refused::Content(3, ContentError::Shelves(Class::Text));
    for mine in [None, Some(&one)] {
        assert_eq!(taken(w.follow(mine, &three).unwrap()), (two.clone(), Some(why.clone())));
    }
    assert_eq!(w.follow(Some(&two), &three), Err(why));

    // Damage is no broken rule: else a damaged stick would pass an old state off as the newest.
    let three = w.publish(1, Some(&two), &["a", "b", "c", "d"]);
    let whole = w.all.clone();
    w.all.0.remove(&three.state.index);
    assert_eq!(w.follow(None, &three.id), Err(Refused::Content(3, ContentError::Missing("the index"))));
    w.all.0.insert(three.state.index, b"[]".to_vec());
    assert!(matches!(w.follow(None, &three.id), Err(Refused::Content(3, ContentError::Damaged(..)))));
    w.all = whole;
    // Nor is a date to come: a thief could put the states of the next months on one stick.
    let late = State { number: 3, previous: two.id, ..two.state.clone() };
    let late = w.sign(1, &late, NOW + 25 * 3_600_000);
    assert_eq!(w.follow(Some(&one), &late), Err(Refused::Future(3)));
}

/// Everybody sees a fault of the chain alike, so the state does not count, and the keeper signs a right one instead.
#[test]
fn a_fault_of_the_chain_does_not_end_a_list() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a"]);
    let two = w.publish(1, Some(&one), &["a", "b"]);
    type Change = fn(&mut State);
    let faults: [(Change, Refused); 4] = [
        (|s| s.number = 4, Refused::Number(4, 2)),
        (|s| s.number = 2, Refused::Number(2, 2)),
        (|s| s.earlier = Some(s.previous), Refused::Earlier(3)),
        (|s| s.keys = Some(s.list), Refused::Keys(3)),
    ];
    let three = w.publish(1, Some(&two), &["a", "b", "c"]);
    for (change, why) in faults {
        let faulty = w.forge(1, &two, &two.entries, change);
        let faulty = neforgeso_core::follow::head(&w.all, &w.keys(), &faulty).unwrap();
        let after = w.forge(1, &faulty, &two.entries, |_| ());
        for tip in [faulty.id, after] {
            assert_eq!(taken(w.follow(Some(&one), &tip).unwrap()), (two.clone(), Some(why.clone())));
            assert_eq!(w.follow(Some(&two), &tip), Err(why.clone()));
            // No contradiction to the right one.
            assert_eq!(w.follow(Some(&three), &tip), Err(why.clone()));
        }
    }
    assert_eq!(w.take(Some(&two), &three.id), three);
}

#[test]
fn a_contradiction_is_resolved() {
    let mut w = World::new();
    let one = w.publish(1, None, &["o"]);
    let a = w.publish(1, Some(&one), &["o", "a"]);
    let a = w.publish(1, Some(&a), &["o", "a", "aa"]);
    let b = w.publish(1, Some(&one), &["o", "b"]);
    let goes_on = w.publish(1, Some(&a), &["o", "a", "aa", "aaa"]);
    let contradiction = Outcome::Contradiction { other: b.id, shared: Some(one.id) };
    assert_eq!(w.follow(Some(&a), &b.id).unwrap().outcome, contradiction);
    // Until it is resolved, neither branch goes on for whoever knows both.
    assert_eq!(w.follow_knowing(&a, &[b.id], &goes_on), contradiction);

    // Goes on from the shorter branch.
    let joined = w.join(&b, &[&a], &["o", "a", "aa", "b"]);
    assert_eq!((joined.state.number, joined.state.previous), (4, b.id));
    let changed = ["o", "a", "aa", "b"].map(|name| joined.entries.entries[&entry(name).work].changed);
    assert_eq!(changed, [1, 4, 4, 2]);
    for mine in [None, Some(&one), Some(&a), Some(&b)] {
        assert_eq!(w.take(mine, &joined.id), joined);
    }
    for (mine, other) in [(&a, b.id), (&b, a.id)] {
        assert!(matches!(w.follow_knowing(mine, &[other], &joined), Outcome::Taken { .. }));
    }
    let next = w.publish(1, Some(&joined), &["o", "a", "aa", "b", "c"]);
    assert_eq!(w.take(Some(&a), &next.id), next);
    assert_eq!(own(&w.all, &w.keys(), &next.id), Ok(Some(next.clone())));
    for old in [&one, &a, &b, &joined] {
        assert_eq!(w.follow(Some(&next), &old.id).unwrap().outcome, Outcome::Behind);
    }
    // A branch that goes on after its end was named is a new contradiction.
    let found = w.follow(Some(&next), &goes_on.id).unwrap().outcome;
    assert_eq!(found, Outcome::Contradiction { other: goes_on.id, shared: Some(one.id) });
    assert_eq!(
        neforgeso_core::follow::ends(&w.all, &w.keys(), &[one.id, a.id, b.id, goes_on.id]).unwrap(),
        BTreeMap::from([(b.id, 2), (goes_on.id, 4)]).into_iter().collect::<Vec<_>>()
    );
}

/// Nobody may use a resolution to lose a book or to make a new one look old.
#[test]
fn a_resolution_that_loses_or_backdates_something() {
    let mut w = World::new();
    let one = w.publish(1, None, &["o"]);
    let a = w.publish(1, Some(&one), &["o", "a"]);
    let b = w.publish(1, Some(&one), &["o", "b"]);
    let ends = vec![a.id, b.id];
    let wb = entry("b").work;
    let resumed = |w: &mut World, number: u64, names: &[&str], change: &dyn Fn(&mut Catalogue)| {
        let mut entries = works(names);
        entries.renew(number, Some(&a.entries));
        change(&mut entries);
        w.forge(1, &a, &entries, |s| (s.number, s.resumes) = (number, Some(ends.clone())))
    };
    let refused = |w: &World, tip, why: ContentError| {
        assert_eq!(w.follow(Some(&a), tip), Err(Refused::Content(3, why)));
        // From the other branch, what is left is the contradiction to the state before it.
        let contradiction = Outcome::Contradiction { other: *tip, shared: Some(one.id) };
        assert_eq!(w.follow(Some(&b), tip).unwrap().outcome, contradiction);
    };
    let lost = resumed(&mut w, 3, &["o", "a"], &|_| ());
    refused(&w, &lost, ContentError::Disappeared(wb));
    let backdated = resumed(&mut w, 3, &["o", "a", "b"], &|e| e.entries.get_mut(&wb).unwrap().changed = 2);
    refused(&w, &backdated, ContentError::Backdated(wb));
    let rights = resumed(&mut w, 3, &["o", "a", "b"], &|e| {
        e.entries.get_mut(&wb).unwrap().rights[0].since = Some(2);
    });
    refused(&w, &rights, ContentError::RightsBackdated(wb));
    let number = resumed(&mut w, 4, &["o", "a", "b"], &|_| ());
    assert_eq!(w.follow(Some(&a), &number), Err(Refused::Number(4, 2)));

    // What a later state has lost is refused as well, for whoever skipped the one that resolved it.
    let good = w.join(&a, &[&b], &["o", "a", "b"]);
    let later = w.forge(1, &good, &a.entries, |s| s.resumes = None);
    assert_eq!(taken(w.follow(Some(&a), &later).unwrap()).0, good);

    // The entries of an end that nobody has are not waited for: one empty state of a thief would block for ever.
    let part = w.all.0.remove(&b.state.index).unwrap();
    let found = w.follow(Some(&a), &lost).unwrap().outcome;
    assert!(matches!(found, Outcome::Taken { unchecked, .. } if unchecked == [b.id]));
    w.all.0.insert(b.state.index, part);
}

/// An end that leads to a branch may itself have dropped a work of it.
#[test]
fn nothing_gets_lost_on_the_way_to_an_end() {
    let mut w = World::new();
    let one = w.publish(1, None, &["o"]);
    let b = w.publish(1, Some(&one), &["o", "x"]);
    let dropped = w.forge(1, &b, &one.entries, |_| ());
    let dropped = neforgeso_core::follow::head(&w.all, &w.keys(), &dropped).unwrap();
    let a = w.publish(1, Some(&one), &["o"]);
    let joined = w.join(&a, &[&dropped], &["o"]);
    let takes = |w: &World, mine: &Head, others: &[Sha256Hash]| {
        let found = follow(&w.all, &w.keys(), Some(mine), others, &joined.id, NOW);
        matches!(found, Ok(Followed { outcome: Outcome::Taken { .. }, .. }))
    };
    assert!(takes(&w, &a, &[]), "nobody here knows better");
    assert!(!takes(&w, &b, &[]));
    assert!(!takes(&w, &a, &[b.id]));
    // Also if nobody has the entries of the end.
    let part = w.all.0.remove(&dropped.state.index).unwrap();
    assert!(!takes(&w, &b, &[]));
    w.all.0.insert(dropped.state.index, part);
    let back = w.publish(1, Some(&joined), &["o", "x"]);
    assert_eq!(w.take(Some(&b), &back.id), back);
}

/// In which order the ends are named makes no difference.
#[test]
fn the_order_of_the_ends() {
    let mut w = World::new();
    let one = w.publish(1, None, &["o"]);
    let b = w.publish(1, Some(&one), &["o", "b"]);
    let b = w.publish(1, Some(&b), &["o", "b", "bb"]);
    // The other branch has an entry that claims to be older than it is.
    let mut old = works(&["o", "y"]);
    old.renew(1, None);
    let p = w.forge(1, &one, &old, |_| ());
    let p = neforgeso_core::follow::head(&w.all, &w.keys(), &p).unwrap();
    for ends in [vec![p.id, b.id], vec![b.id, p.id]] {
        let mut entries = works(&["o", "y", "b", "bb"]);
        entries.renew(4, Some(&p.entries));
        let joined = w.forge(1, &p, &entries, |s| (s.number, s.resumes) = (4, Some(ends)));
        for mine in [&one, &b] {
            let found = w.follow(Some(mine), &joined);
            assert!(!matches!(found, Ok(Followed { outcome: Outcome::Taken { .. }, .. })), "{}", mine.state.number);
        }
    }
}

/// A state without the form of one does not count, and is never named as the end of a branch.
#[test]
fn a_state_without_form() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a"]);
    let two = w.publish(1, Some(&one), &["a", "b"]);
    for (name, wrong) in [("count", json!("5")), ("shelves", json!({"audio": 0})), ("number", json!("3"))] {
        let mut state = serde_json::to_value(&two.state).unwrap();
        (state["previous"], state["number"]) = (json!(two.id), json!(3));
        state[name] = wrong;
        let signer = keys(1);
        let time = Clock::new(device_of(signer.verifying())).now(NOW);
        let id = w.all.keep(&Signed::sign(Event::new(time, 1, None, &state).unwrap(), &signer).unwrap());
        let (head, passed) = taken(w.follow(Some(&one), &id).unwrap());
        assert_eq!(head, two);
        assert!(matches!(passed, Some(Refused::Form(_))), "{name}");
        assert!(matches!(w.follow(Some(&two), &id), Err(Refused::Form(_))));
        let other = w.publish(1, Some(&one), &["a", "c"]);
        let contradiction = Outcome::Contradiction { other: two.id, shared: Some(one.id) };
        assert_eq!(w.follow(Some(&other), &id).unwrap().outcome, contradiction);
    }
}

/// A branch the keeper never heard of holds nobody up if nothing of it is lost.
#[test]
fn a_branch_that_was_not_named() {
    let mut w = World::new();
    let one = w.publish(1, None, &["o"]);
    let a = w.publish(1, Some(&one), &["o", "a"]);
    let b = w.publish(1, Some(&one), &["o", "b"]);
    let c = w.publish(1, Some(&one), &["o", "c"]);
    let joined = w.join(&a, &[&b], &["o", "a", "b"]);
    let contradiction = Outcome::Contradiction { other: joined.id, shared: Some(one.id) };
    assert_eq!(w.follow(Some(&c), &joined.id).unwrap().outcome, contradiction);
    assert_eq!(
        w.follow_knowing(&a, &[b.id, c.id], &joined),
        Outcome::Contradiction { other: c.id, shared: Some(one.id) }
    );
    let next = w.publish(1, Some(&joined), &["o", "a", "b", "c"]);
    assert_eq!(w.take(Some(&c), &next.id), next);
    assert!(matches!(w.follow_knowing(&a, &[b.id, c.id], &next), Outcome::Taken { .. }));
    assert_eq!(w.follow(Some(&next), &c.id).unwrap().outcome, Outcome::Behind);

    // Without a state that resolves something, having all works is not enough.
    let all = w.publish(1, Some(&a), &["o", "a", "b", "c"]);
    assert!(matches!(w.follow(Some(&c), &all.id).unwrap().outcome, Outcome::Contradiction { .. }));
    // Two that resolve the same: nobody goes to and fro between them.
    let again = w.join(&b, &[&a], &["o", "a", "b"]);
    for (mine, tip) in [(&joined, &again), (&again, &joined)] {
        assert!(matches!(w.follow(Some(mine), &tip.id).unwrap().outcome, Outcome::Contradiction { .. }));
    }
}

/// A list has at most 10,000 states. One above that is as if nobody had it, also as the end of a branch.
#[test]
fn a_list_has_an_end() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a"]);
    let two = w.publish(1, Some(&one), &["a"]);
    // The number alone says so.
    let far = w.forge(1, &two, &two.entries.clone(), |s| s.number = 10_001);
    let beside = w.forge(1, &one, &one.entries.clone(), |s| s.number = 10_001);
    for tip in [far, beside] {
        for mine in [None, Some(&two)] {
            assert_eq!(w.follow(mine, &tip), Err(Refused::TooMany(10_001)));
        }
        let found = neforgeso_core::follow::follow_each(&w.all, &w.keys(), &two, &[tip], NOW);
        assert_eq!(found, [Err(Refused::TooMany(10_001))]);
    }
}

/// A long branch that was joined counts, too, although the numbers stay low.
#[test]
#[ignore = "signs 10,000 states: run it with --release"]
fn joined_branches_count() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a"]);
    let two = w.publish(1, Some(&one), &["a"]);
    let (mut left, mut right) = (w.publish(1, Some(&two), &["a", "b"]), w.publish(1, Some(&two), &["a", "c"]));
    for _ in 1..4_998 {
        left = w.publish(1, Some(&left), &["a", "b"]);
        right = w.publish(1, Some(&right), &["a", "c"]);
    }
    left = w.publish(1, Some(&left), &["a", "b"]);
    let last = w.join(&left, &[&right], &["a", "b", "c"]);
    assert_eq!(states(&w.all, &w.keys(), &last.id), 10_000);
    let beyond = w.publish(1, Some(&last), &["a", "b", "c", "d"]);
    assert_eq!(beyond.state.number, 5_003);
    for mine in [None, Some(&left)] {
        assert!(matches!(w.follow(mine, &last.id).unwrap().outcome, Outcome::Taken { passed: None, .. }));
        assert_eq!(w.follow(mine, &beyond.id), Err(Refused::TooMany(5_003)));
    }
    // Whoever took it when the branch was missing keeps it, also if that turns up.
    assert!(matches!(w.follow(Some(&beyond), &beyond.id).unwrap().outcome, Outcome::Same));
    assert!(matches!(w.follow(Some(&beyond), &last.id).unwrap().outcome, Outcome::Behind));
}

/// Two branches go on from the reader's state, and nobody has the entries of one: they contradict each other all the same.
#[test]
fn a_branch_without_entries_is_one() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a"]);
    let two = w.publish(1, Some(&one), &["a"]);
    let three = w.publish(1, Some(&two), &["a", "b"]);
    let plain = w.publish(1, Some(&two), &["a", "c"]);
    // It goes on from the first state, and leads to the second by `resumes` alone.
    let joins = w.join(&one, &[&two], &["a", "d"]);
    for side in [&plain, &joins] {
        let entries = w.all.0.remove(&side.state.index).unwrap();
        let found = neforgeso_core::follow::follow_each(&w.all, &w.keys(), &two, &[three.id, side.id], NOW);
        for (found, end) in found.into_iter().zip([side, &three]) {
            let Ok(Followed { outcome: Outcome::Contradiction { other, .. }, .. }) = found else { panic!("{found:?}") };
            assert_eq!(other, end.id);
        }
        w.all.0.insert(side.state.index, entries);
    }
}

/// Many branches are compared as each alone would be, also if one of them leads to something missing.
#[test]
fn many_branches_at_once() {
    let mut w = World::new();
    let mut head = w.publish(1, None, &["o"]);
    let first = head.clone();
    for _ in 2..=101 {
        head = w.publish(1, Some(&head), &["o"]);
    }
    let mine = w.publish(1, Some(&head), &["o", "a"]);
    let lost = w.publish(1, Some(&first), &["o", "x"]);
    let after_lost = w.publish(1, Some(&lost), &["o", "x"]);
    w.all.0.remove(&lost.id);
    let bad = w.forge(1, &mine, &first.entries, |s| s.earlier = mine.state.earlier);
    let next = w.publish(1, Some(&mine), &["o", "a", "b"]);
    let mut tips = vec![after_lost.id, bad, first.id, next.id, mine.id];
    for name in ["c", "d", "e"] {
        tips.push(w.publish(1, Some(&head), &["o", name]).id);
        tips.push(w.publish(1, Some(&first), &["o", name]).id);
    }
    tips.push(after_lost.id);
    let found = neforgeso_core::follow::follow_each(&w.all, &w.keys(), &mine, &tips, NOW);
    let alone: Vec<_> = tips.iter().map(|tip| w.follow(Some(&mine), tip)).collect();
    // Two that go on from the own state and part later contradict each other; nobody sees that in one of them alone.
    for (at, other) in [(1, next.id), (3, bad)] {
        let apart = Outcome::Contradiction { other, shared: Some(mine.id) };
        assert_eq!(found[at], Ok(Followed { outcome: apart, back: None, missed: Vec::new() }));
    }
    let same = |at: &usize| ![1, 3].contains(at);
    for at in (0..tips.len()).filter(same) {
        assert_eq!(found[at], alone[at]);
    }
    let said: Vec<&str> = alone.iter().take(6).map(said).collect();
    assert_eq!(said, ["refused", "refused", "behind", "taken", "same", "contradiction"]);
    tips.remove(3);
    let without = neforgeso_core::follow::follow_each(&w.all, &w.keys(), &mine, &tips, NOW);
    assert_eq!(without[1], alone[1]);
}

/// A state joins at most 100 ends. Whoever knows more signs several, one after the other (protocol, 4.4).
#[test]
fn at_most_100_ends_are_joined_at_once() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a"]);
    let ends: Vec<Head> = (0..101).map(|n| w.publish(1, Some(&one), &["a", &format!("{n}")])).collect();
    let names: Vec<String> = ["a".into()].into_iter().chain((0..101).map(|n| n.to_string())).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let too_many = w.join(&ends[0], &ends[1..].iter().collect::<Vec<_>>(), &names);
    assert_eq!(w.follow(Some(&ends[0]), &too_many.id), Err(Refused::Resumes(3)));
    let first = w.join(&ends[0], &ends[1..100].iter().collect::<Vec<_>>(), &names[..101]);
    assert_eq!(w.take(Some(&ends[1]), &first.id), first);
    let last = w.join(&first, &[&ends[100]], &names);
    for mine in [&ends[0], &ends[1], &ends[100], &first] {
        let others: Vec<_> = ends.iter().map(|end| end.id).filter(|id| *id != mine.id).collect();
        let outcome = w.follow_knowing(mine, &others, &last);
        assert!(matches!(outcome, Outcome::Taken { head, apart: None, .. } if *head == last));
    }
}

/// The first states already contradict each other, and the key was changed afterwards.
#[test]
fn a_contradiction_from_the_start() {
    let mut w = World::new();
    let a = w.publish(1, None, &["a"]);
    let b = w.publish(1, None, &["b"]);
    let joined = w.join(&a, &[&b], &["a", "b"]);
    assert_eq!(w.take(Some(&b), &joined.id), joined);
    w.change(2, Some(1), 3, 4, Some(&joined));
    let next = w.publish(3, Some(&joined), &["a", "b", "c"]);
    for mine in [None, Some(&a), Some(&b), Some(&joined)] {
        assert_eq!(w.take(mine, &next.id), next);
    }
    // A branch of the old key is void, and no end that could be named.
    let late = w.publish(1, Some(&a), &["a"]);
    let named = w.forge(3, &next, &next.entries, |s| s.resumes = Some(vec![next.id, late.id]));
    assert_eq!(w.follow(Some(&next), &named), Err(Refused::Resumes(4)));
}

#[test]
fn a_planned_change_of_key() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a"]);
    let change = w.change(2, Some(1), 3, 4, Some(&one));
    let two = w.publish(3, Some(&one), &["a", "b"]);
    assert_eq!(w.take(Some(&one), &two.id), two);
    assert_eq!(w.take(None, &two.id), two);
    // The old key goes on – after the state the change names, nothing of it counts.
    let old = w.forge(1, &one, &works(&[]), |_| ());
    assert_eq!(w.follow(Some(&two), &old).unwrap().outcome, Outcome::Behind);
    assert_eq!(w.follow(Some(&one), &old).unwrap().outcome, Outcome::Behind);
    let after = w.forge(1, &two, &two.entries.clone(), |s| s.keys = None);
    assert_eq!(w.follow(Some(&two), &after).unwrap().outcome, Outcome::Behind);
    // The new key cannot go back behind it either.
    let before = w.forge(3, &one, &works(&[]), |s| {
        (s.number, s.previous, s.keys) = (1, s.list, Some(change));
    });
    assert_eq!(w.follow(None, &before), Err(Refused::KeyOrder(1)));
    // Each state of the new key names the change.
    let silent = w.forge(3, &two, &two.entries.clone(), |s| s.keys = None);
    assert_eq!(w.follow(Some(&two), &silent), Err(Refused::Keys(3)));
}

#[test]
fn whoever_took_a_thiefs_states_comes_back() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a"]);
    let two = w.publish(1, Some(&one), &["a", "b"]);
    let stolen = w.publish(1, Some(&two), &["a", "b", "x"]);
    let stolen = w.publish(1, Some(&stolen), &["a", "b", "x", "y"]);
    // An emergency: only the recovery key signs.
    w.change(2, None, 3, 4, Some(&two));
    let followed = w.follow(Some(&stolen), &stolen.id).unwrap();
    assert_eq!(
        followed,
        Followed { outcome: Outcome::Behind, back: Some(Some(Box::new(two.clone()))), missed: Vec::new() }
    );
    let three = w.publish(3, Some(&two), &["a", "b", "c"]);
    let followed = w.follow(Some(&stolen), &three.id).unwrap();
    assert!(matches!(followed.outcome, Outcome::Taken { head, .. } if *head == three));
    // Whoever had not come so far when the key was stolen notices nothing.
    assert_eq!(w.take(Some(&one), &three.id), three);
}

#[test]
fn a_planned_change_beats_an_emergency() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a"]);
    let start = w.keys();
    // A thief with the recovery key alone.
    w.change_after(&start, 2, None, 7, 8, Some(&one));
    let thief = w.publish(7, Some(&one), &["a", "x"]);
    assert_eq!(w.take(Some(&one), &thief.id), thief);
    // The keeper has both.
    w.change_after(&start, 2, Some(1), 3, 4, Some(&one));
    let two = w.publish(3, Some(&one), &["a", "b"]);
    let followed = w.follow(Some(&thief), &two.id).unwrap();
    assert_eq!(followed.back, Some(Some(Box::new(one.clone()))));
    assert!(matches!(followed.outcome, Outcome::Taken { head, .. } if *head == two));
    // The state of the key that was beaten is void, like one of an old key.
    assert_eq!(w.follow(Some(&two), &thief.id).unwrap().outcome, Outcome::Behind);
    assert_eq!(w.take(None, &thief.id), one);
    // Two planned ones: the list stands still.
    w.change_after(&start, 2, Some(1), 5, 6, Some(&one));
    assert_eq!(w.keys().disputed.len(), 2);
    assert_eq!(
        w.follow(Some(&one), &two.id).unwrap(),
        Followed { outcome: Outcome::Refused(Refused::KeysDisputed), back: None, missed: Vec::new() }
    );
}

#[test]
fn changes_that_do_not_count() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a"]);
    let start = w.keys();
    // Not the recovery key; the current key alone; a wrong signature of the "current" key; the old key again.
    w.change_after(&start, 9, Some(1), 3, 4, Some(&one));
    w.change_after(&start, 1, Some(1), 3, 4, Some(&one));
    w.change_after(&start, 2, Some(9), 3, 4, Some(&one));
    w.change_after(&start, 2, Some(1), 1, 4, Some(&one));
    assert_eq!((w.keys().epochs(), &w.keys().disputed), (start.epochs(), &vec![]));
    // Before the first state.
    w.change_after(&start, 2, Some(1), 3, 4, None);
    let first = w.publish(3, None, &["b"]);
    assert_eq!(w.take(None, &first.id), first);
    assert_eq!(w.follow(Some(&one), &first.id).unwrap().back, Some(None));
    // One change after another, without a state between them.
    w.change(4, Some(3), 5, 6, Some(&first));
    w.change(6, None, 7, 8, Some(&first));
    let second = w.publish(7, Some(&first), &["b", "c"]);
    assert_eq!(w.take(None, &second.id), second);
}

#[test]
fn many_entries_lie_in_several_parts() {
    let mut w = World::new();
    let names: Vec<String> = (0..6000).map(|n| format!("A work with a title of some length, number {n}")).collect();
    let head = w.publish(1, None, &names.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!((head.state.parts, head.state.count), (2, 6000));
    assert_eq!(head.state.shelves, BTreeMap::from([(Class::Text, 4), (Class::Large, 0)]));
    assert_eq!(w.take(None, &head.id), head);
}

/// `earlier` helps to fetch what is between, but leads past nothing.
#[test]
fn a_state_between_is_missing() {
    let mut w = World::new();
    let mut line: Vec<Head> = Vec::new();
    for _ in 0..201 {
        line.push(w.publish(1, line.last(), &["a"]));
    }
    let (tip, gone) = (&line[200], line[149].id);
    assert_eq!((tip.state.earlier, line[199].state.earlier), (Some(line[199].id), Some(line[99].id)));
    let side = w.publish(1, Some(&line[199]), &["a", "x"]);
    let begin = w.keys();
    w.change(2, Some(1), 3, 4, Some(tip));
    let keys = w.keys();
    let kept = w.all.0.remove(&gone).unwrap();
    // Also if a hundred that `earlier` names was taken before, and for whoever has nothing yet or has to go back.
    for mine in [None, Some(&line[99]), Some(&line[148])] {
        assert_eq!(follow(&w.all, &begin, mine, &[], &tip.id, NOW), Err(ListError::Missing("state").into()));
    }
    assert!(follow(&w.all, &keys, Some(&side), &[], &tip.id, NOW).is_err());
    // One before the gap is taken, although a newer one is known that cannot be reached.
    assert_eq!(taken(follow(&w.all, &begin, Some(&line[99]), &[], &line[148].id, NOW).unwrap()).0.id, line[148].id);
    // Whoever stands behind the gap needs nothing of it.
    assert_eq!(taken(follow(&w.all, &begin, Some(&line[150]), &[], &tip.id, NOW).unwrap()).0.id, tip.id);
    w.all.0.insert(gone, kept);
    for mine in [None, Some(&line[99]), Some(&line[148])] {
        assert_eq!(taken(follow(&w.all, &begin, mine, &[], &tip.id, NOW).unwrap()).0.id, tip.id);
    }
    let back = follow(&w.all, &keys, Some(&side), &[], &tip.id, NOW).unwrap().back;
    assert_eq!(back.unwrap().unwrap().id, tip.id);
}

/// Counts how often each signed object is read.
struct Counting<'a>(&'a Memory, std::cell::RefCell<BTreeMap<Sha256Hash, u32>>);

impl Source for Counting<'_> {
    fn signed(&self, id: &Sha256Hash) -> Result<Option<Vec<u8>>, String> {
        *self.1.borrow_mut().entry(*id).or_default() += 1;
        self.0.signed(id)
    }
    fn bytes(&self, hash: &Sha256Hash) -> Result<Option<Vec<u8>>, String> {
        self.0.bytes(hash)
    }
}

#[test]
fn a_long_list_is_read_once() {
    let mut w = World::new();
    let first = w.publish(1, None, &["a", "b"]);
    // All later ones lost a work, and behind the third an end is missing.
    let mut head = w.publish(1, Some(&first), &["a"]);
    let gone = Head { id: Sha256Hash::of(b"gone"), ..first.clone() };
    head = w.join(&head, &[&gone], &["a"]);
    for _ in 0..60 {
        head = w.publish(1, Some(&head), &["a"]);
    }
    let source = Counting(&w.all, Default::default());
    let begin = w.keys();
    assert!(follow(&source, &begin, Some(&first), &[], &head.id, NOW).is_err());
    let most = |source: &Counting| source.1.take().into_iter().filter(|(id, _)| *id != gone.id).map(|(_, n)| n).max();
    assert_eq!(most(&source), Some(1));
    let states = BTreeSet::from_iter(w.all.0.keys().filter(|id| head_of(&w, id)).copied());
    assert_eq!(states.len(), 63);
    told_by(&source, &begin, &first, &states);
    assert_eq!(most(&source), Some(1));

    // Back from a branch after a change of key.
    let mut w = World::new();
    let mut line = vec![w.publish(1, None, &["a"])];
    for n in 0..60 {
        let names = if n % 2 == 0 { &["a", "b"][..] } else { &["a", "b", "c"] };
        line.push(w.publish(1, line.last(), names));
    }
    let side = w.publish(1, Some(&line[58]), &["a", "b", "x"]);
    w.change(2, Some(1), 3, 4, line.last());
    let keys = w.keys();
    let source = Counting(&w.all, Default::default());
    let followed = follow(&source, &keys, Some(&side), &[], &line[60].id, NOW).unwrap();
    assert!(followed.back.is_some());
    let states: BTreeSet<Sha256Hash> = line.iter().map(|head| head.id).collect();
    let read = source.1.take();
    assert!(read.iter().filter(|(id, _)| states.contains(id)).all(|(_, n)| *n == 1));
}

fn head_of(w: &World, id: &Sha256Hash) -> bool {
    head(&w.all, &w.keys(), id).is_ok()
}

/// An old pair of keys, found years later, must not take over the list of those who have long followed the change.
#[test]
fn a_change_becomes_final() {
    for planned in [None, Some(1)] {
        let mut w = World::new();
        let one = w.publish(1, None, &["a"]);
        let start = w.keys();
        let change = w.change_after(&start, 2, planned, 3, 4, Some(&one));
        let two = w.publish(3, Some(&one), &["a", "b"]);
        let found = w.change_after(&start, 2, Some(1), 7, 8, None);
        // Whoever has no memory: the planned one wins, or the list stands still.
        assert_eq!(w.keys().newest().id == found, planned.is_none());
        assert_eq!(w.keys().disputed.len(), if planned.is_none() { 0 } else { 2 });
        let keys = w.keys_final(&[change]);
        assert_eq!((keys.newest().id, &keys.disputed, &keys.late), (change, &vec![], &vec![found]));
        assert_eq!(follow(&w.all, &keys, Some(&two), &[], &two.id, NOW).unwrap().outcome, Outcome::Same);
    }
    // An emergency beside a planned change changes nothing and is not worth a word.
    let mut w = World::new();
    let start = w.keys();
    let change = w.change_after(&start, 2, Some(1), 3, 4, None);
    w.change_after(&start, 2, None, 7, 8, None);
    assert_eq!(w.keys_final(&[change]).late, vec![]);
}

#[test]
fn the_same_change_signed_twice_is_one() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a"]);
    let start = w.keys();
    let first = w.change_after(&start, 2, Some(1), 3, 4, Some(&one));
    let two = w.publish(3, Some(&one), &["a", "b"]);
    let second = change_key(
        start.list(),
        start.newest(),
        &keys(2),
        None,
        (keys(3).verifying(), keys(4).verifying()),
        Some(one.id),
        NOW + 5,
    );
    let second = w.all.keep(&second);
    w.changes.push(second);
    let now = w.keys();
    assert!(now.disputed.is_empty() && now.newest().planned);
    assert_eq!(BTreeSet::from_iter(now.changes()), BTreeSet::from([first, second]));
    // States may name the one or the other, and so may the next change.
    assert_eq!(w.take(Some(&one), &two.id), two);
    w.change(4, Some(3), 5, 6, Some(&two));
    let three = w.publish(5, Some(&two), &["a", "b", "c"]);
    assert_eq!(w.take(Some(&one), &three.id), three);
}

/// A key that is out of use can branch off anywhere: nothing of it counts, and it is no contradiction.
#[test]
fn an_old_key_cannot_disturb() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a"]);
    let two = w.publish(1, Some(&one), &["a", "b"]);
    let aside = w.publish(1, Some(&one), &["a", "x"]);
    w.change(2, Some(1), 3, 4, Some(&two));
    let three = w.publish(3, Some(&two), &["a", "b", "c"]);
    assert_eq!(w.follow(Some(&three), &aside.id).unwrap().outcome, Outcome::Behind);
    assert_eq!(w.follow(Some(&two), &aside.id).unwrap().outcome, Outcome::Behind);
}

/// A signature that is not valid is damage. Going back for it would let an old copy pass as the newest.
#[test]
fn a_damaged_signature_takes_nobody_back() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a"]);
    let two = w.publish(1, Some(&one), &["a", "b"]);
    let mut json: Value = serde_json::from_slice(&w.all.0[&two.id]).unwrap();
    let other: Value = serde_json::from_slice(&w.all.0[&one.id]).unwrap();
    let signature = json.as_object().unwrap().keys().find(|name| *name != "event" && json[*name] != other[*name]);
    let signature = signature.unwrap().clone();
    json[&signature] = other[&signature].clone();
    w.all.0.insert(two.id, kernoid_core::to_canonical_vec(&json).unwrap());
    let damage = Err(Refused::List(ListError::Signature("state")));
    assert_eq!(w.follow(Some(&two), &one.id), damage);
    assert_eq!(own(&w.all, &w.keys(), &two.id).map(|_| ()), Err(Refused::List(ListError::Signature("state"))));
}

/// The keeper's clock was two years ahead once; then it is right again.
#[test]
fn one_wrong_clock_does_not_end_a_list() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a"]);
    let late = NOW + 2 * 365 * 86_400_000;
    let two = publish(&keys(1), &w.keys(), &w.founding, Some(&one), &[], works(&["a", "b"]), late);
    let two = w.keep(two);
    assert_eq!(w.follow(Some(&one), &two.id), Err(Refused::Future(2)));
    assert_eq!(own(&w.all, &w.keys(), &two.id), Ok(Some(two.clone())));
    let three = w.publish(1, Some(&two), &["a", "b", "c"]);
    assert_eq!(three.signed.event().time.wall_ms, NOW);
    assert_eq!(w.take(Some(&one), &three.id), three);
}

#[test]
fn entries_and_parts_have_a_form() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a"]);
    let form = |w: &mut World, change: &dyn Fn(&mut Entry)| {
        let mut entries = one.entries.clone();
        entries.entries.values_mut().for_each(change);
        let id = w.forge(1, &one, &entries, |_| ());
        matches!(w.follow(Some(&one), &id), Err(Refused::Content(2, ContentError::Form(_))))
    };
    assert!(!form(&mut w, &|entry| entry.title = "x".repeat(60_000)));
    assert!(form(&mut w, &|entry| entry.title = "x".repeat(70_000)));
    assert!(form(&mut w, &|entry| entry.size = 1 << 40));
    assert!(form(&mut w, &|entry| entry.rights.push(entry.rights[0].clone())));

    let part = [b" ".as_slice(), &one.entries.to_parts().parts[0]].concat();
    let index = kernoid_core::to_canonical_vec(&[Sha256Hash::of(&part)]).unwrap();
    let hash = Sha256Hash::of(&index);
    w.all.0.insert(Sha256Hash::of(&part), part);
    w.all.0.insert(hash, index);
    let spaced = w.forge(1, &one, &one.entries.clone(), |s| s.index = hash);
    assert!(matches!(w.follow(Some(&one), &spaced), Err(Refused::Content(2, ContentError::Unreadable(..)))));
}

/// What a rule calculates with has to be right; what only describes is kept as it is.
#[test]
fn unknown_and_wrong_values() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a"]);
    let plain = serde_json::to_value(&one.entries.entries[&entry("a").work]).unwrap();
    let mut tried = |change: &dyn Fn(&mut Value)| {
        let mut entry = plain.clone();
        change(&mut entry);
        let part = kernoid_core::to_canonical_vec(&[entry]).unwrap();
        let index = kernoid_core::to_canonical_vec(&[Sha256Hash::of(&part)]).unwrap();
        let hash = Sha256Hash::of(&index);
        w.all.0.insert(Sha256Hash::of(&part), part);
        w.all.0.insert(hash, index);
        let id = w.forge(1, &one, &one.entries, |s| s.index = hash);
        w.follow(Some(&one), &id).map(|followed| match followed.outcome {
            Outcome::Taken { head, .. } => head.entries.entries.into_values().next().unwrap(),
            other => panic!("{other:?}"),
        })
    };
    for name in ["work", "title", "kind", "size", "class", "changed"] {
        assert!(tried(&|e| drop(e.as_object_mut().unwrap().remove(name))).is_err(), "{name}");
    }
    for (name, wrong) in [
        ("by", json!("x")),
        ("lang", json!(null)),
        ("rights", json!({})),
        ("made", json!(1808)),
        ("made", json!(null)),
        ("stage", json!(null)),
        ("class", json!("huge")),
        ("changed", json!("2")),
        ("changed", json!(-1)),
        ("size", json!("1000")),
    ] {
        assert!(tried(&|e| e[name] = wrong.clone()).is_err(), "{name} {wrong}");
    }
    for (name, wrong) in [("since", json!(null)), ("since", json!("1")), ("status", json!(1)), ("in", json!(null))] {
        assert!(tried(&|e| e["rights"][0][name] = wrong.clone()).is_err(), "{name} {wrong}");
    }
    for name in ["by", "lang", "rights"] {
        assert!(tried(&|e| drop(e.as_object_mut().unwrap().remove(name))).is_ok(), "{name}");
    }
    for (name, odd) in [
        ("kind", json!("film")),
        ("stage", json!("half")),
        ("made", json!("long ago")),
        ("of", json!(1)),
        ("sponsor", json!(null)),
        ("removed", json!({"on": "2027-01-01"})),
    ] {
        let kept = serde_json::to_value(tried(&|e| e[name] = odd.clone()).unwrap()).unwrap();
        assert_eq!(kept[name], odd);
    }
    assert!(tried(&|_| ()).unwrap().rights[0].cleared());
    for (name, odd) in [("in", "pt"), ("in", "PRT"), ("in", ""), ("status", "maybe")] {
        let kept = tried(&|e| e["rights"][0][name] = odd.into()).unwrap();
        assert!(!kept.rights[0].cleared(), "{odd}");
        assert_eq!(serde_json::to_value(&kept).unwrap()["rights"][0][name], odd);
    }
}

/// Another version is no fault of the keeper, whatever else it changes.
#[test]
fn a_newer_version_asks_for_a_newer_program() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a"]);
    for version in [json!(1), json!("1.0")] {
        let mut state = serde_json::to_value(&one.state).unwrap();
        state["v"] = version.clone();
        state["number"] = json!("two");
        let keys = keys(1);
        let time = Clock::new(device_of(keys.verifying())).now(NOW);
        let id = w.all.keep(&Signed::sign(Event::new(time, 1, None, &state).unwrap(), &keys).unwrap());
        assert_eq!(w.follow(Some(&one), &id), Err(ListError::Version("state", version.to_string()).into()));
    }
}

const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors.json");

fn said(result: &Result<Followed, Refused>) -> &'static str {
    match result {
        Err(_) => "refused",
        Ok(followed) => match followed.outcome {
            Outcome::Taken { .. } => "taken",
            Outcome::Same => "same",
            Outcome::Behind => "behind",
            Outcome::Contradiction { .. } => "contradiction",
            Outcome::Refused(_) => "refused",
        },
    }
}

/// A state that goes on from `head`, with its event changed before it is signed.
fn raw(all: &mut Memory, head: &Head, change: &dyn Fn(&mut Value)) -> Sha256Hash {
    let mut state = serde_json::to_value(&head.state).unwrap();
    (state["previous"], state["number"]) = (json!(head.id), json!(head.state.number + 1));
    let signer = keys(1);
    let time = Clock::new(device_of(signer.verifying())).now(NOW);
    let signed = Signed::sign(Event::new(time, 1, None, &state).unwrap(), &signer).unwrap();
    let mut event = serde_json::from_slice::<Value>(&signed.to_canonical()).unwrap()["event"].take();
    change(&mut event);
    let event = kernoid_core::to_canonical_vec(&event).unwrap();
    let id = Sha256Hash::of(&event);
    let sig = Bytes(signer.sign(&[b"kernoid signed event v1\0", &event[..]].concat()));
    let event: Value = serde_json::from_slice(&event).unwrap();
    let signed = json!({"type": "signed", "key": signer.verifying().id(), "sig": sig, "event": event});
    all.0.insert(id, kernoid_core::to_canonical_vec(&signed).unwrap());
    id
}

/// The cases in `vectors.json`, for programs written by others from the protocol alone, too.
#[test]
fn vectors() {
    let file: Value = serde_json::from_slice(&fs::read(VECTORS).unwrap()).unwrap();
    let mut all = Memory::default();
    for (hash, object) in file["signed"].as_object().unwrap() {
        all.0.insert(hash.parse().unwrap(), kernoid_core::to_canonical_vec(object).unwrap());
    }
    for (hash, bytes) in file["bytes"].as_object().unwrap() {
        all.0.insert(hash.parse().unwrap(), bytes.as_str().unwrap().as_bytes().to_vec());
    }
    let id = |value: &Value| value.as_str().map(|id| id.parse::<Sha256Hash>().unwrap());
    let now = file["now_ms"].as_u64().unwrap();
    for case in file["cases"].as_array().unwrap() {
        let changes: Vec<_> = case["changes"].as_array().unwrap().iter().filter_map(id).collect();
        // What the reader took before, it took with the keys known then.
        let known: Vec<_> = case["changes_before"].as_array().unwrap().iter().filter_map(id).collect();
        let list = id(&file["list"]).unwrap();
        let before = Keys::read(&all, &list, &known, &BTreeSet::new()).unwrap().2;
        let mine = id(&case["mine"]).map(|mine| neforgeso_core::follow::head(&all, &before, &mine).unwrap());
        let finals = case["finals"].as_array().into_iter().flatten().filter_map(id).collect();
        let keys = Keys::read(&all, &list, &changes, &finals).unwrap().2;
        let others: Vec<_> = case["others"].as_array().into_iter().flatten().filter_map(id).collect();
        // As the library does: what a source names tells of ends.
        let others = match &mine {
            Some(mine) => told_by(&all, &keys, mine, &others.into_iter().collect()).into_iter().collect(),
            None => others,
        };
        let result = follow(&all, &keys, mine.as_ref(), &others, &id(&case["tip"]).unwrap(), now);
        assert_eq!(said(&result), case["expect"], "{}: {result:?}", case["name"]);
        if let (Some(takes), Ok(Followed { outcome: Outcome::Taken { head, .. }, .. })) = (id(&case["takes"]), &result)
        {
            assert_eq!(head.id, takes, "{}", case["name"]);
        }
        let back = result.ok().and_then(|followed| followed.back);
        assert_eq!(back.is_some(), case.get("back").is_some(), "{}", case["name"]);
        if let Some(back) = back {
            assert_eq!(back.map(|head| head.id), id(&case["back"]), "{}", case["name"]);
        }
    }
}

/// The signed object the protocol shows (2.1) is the one in `vectors.json`, and has the id named there.
#[test]
fn the_example_of_the_protocol() {
    let text = include_str!("../../../docs/protocol.md");
    let (_, section) = text.split_once("### 2.1 ").unwrap();
    let (json, after) = section.split_once("```json").unwrap().1.split_once("```").unwrap();
    let shown: Value = serde_json::from_str(json).unwrap();
    let file: Value = serde_json::from_slice(&fs::read(VECTORS).unwrap()).unwrap();
    let event = kernoid_core::to_canonical_vec(&shown["event"]).unwrap();
    let id = Sha256Hash::of(&event).to_string();
    assert!(after.contains(&format!("{} bytes here: `{id}`", event.len())), "{id}, {} bytes", event.len());
    let whole = &file["signed"][&id];
    assert_eq!((&shown["event"], &shown["key"]), (&whole["event"], &whole["key"]));
    assert!(whole["sig"].as_str().unwrap().starts_with(shown["sig"].as_str().unwrap().trim_end_matches('…')));
}

/// Writes `vectors.json` anew: `cargo test -p neforgeso-core --test follow -- --ignored write_vectors`. Signatures
/// change each time, so only when a case is added.
#[test]
#[ignore = "writes a file of the repository"]
fn write_vectors() {
    let mut w = World::new();
    let one = w.publish(1, None, &["a", "b"]);
    let two = w.publish(1, Some(&one), &["a", "b", "c"]);
    let three = w.publish(1, Some(&two), &["a", "b", "c", "d"]);
    let same = one.entries.clone();
    let mut cases = Vec::new();
    let none: &[Sha256Hash] = &[];
    let mut case = |name: &str, mine: Option<&Head>, tip: Sha256Hash, (before, changes), expect: &str| {
        cases.push(json!({"name": name, "mine": mine.map(|h| h.id), "tip": tip, "changes_before": before,
            "changes": changes, "expect": expect}));
    };
    let start = (none, none);
    case("the first state a reader takes", None, three.id, start, "taken");
    case("from one state to the one after the next", Some(&one), three.id, start, "taken");
    case("nothing new", Some(&three), three.id, start, "same");
    case("an old stick", Some(&three), one.id, start, "behind");
    let branch = w.publish(1, Some(&one), &["a", "b", "x"]);
    case("two states name the same previous one", Some(&two), branch.id, start, "contradiction");
    case("signed with a key that is not the list's", Some(&one), w.forge(9, &one, &same, |_| ()), start, "refused");
    case("a number is skipped", Some(&one), w.forge(1, &one, &same, |s| s.number = 3), start, "refused");
    // Any other wrong number leads to the state before it. This one is as if nobody had it.
    let beyond = w.forge(1, &three, &three.entries, |s| s.number = 10_001);
    case("a state above the limit", Some(&one), beyond, start, "refused");
    case("a state above the limit, and the reader has nothing", None, beyond, start, "refused");
    let named = Head { id: beyond, ..three.clone() };
    let begun = w.keys();
    let to_beyond = [w.change_after(&begun, 2, Some(1), 41, 42, Some(&named))];
    // It is for this case alone.
    w.changes.clear();
    let changed = (none, to_beyond.as_slice());
    case("a change of key names a state above the limit", Some(&one), three.id, changed, "refused");
    let gone = w.forge(1, &one, &works(&["a"]), |_| ());
    case("an entry has disappeared", Some(&one), gone, start, "refused");
    let mut backdated = same.clone();
    backdated.entries.insert(entry("c").work, Entry { changed: 1, rights: vec![], ..entry("c") });
    let backdated = w.forge(1, &one, &backdated, |_| ());
    case("a new entry claims to be old", Some(&one), backdated, start, "refused");
    let mut cleared = same.clone();
    cleared.entries.insert(entry("c").work, Entry { changed: 2, ..entry("c") });
    cleared.entries.get_mut(&entry("c").work).unwrap().rights[0].since = Some(1);
    let cleared = w.forge(1, &one, &cleared, |_| ());
    case("a right claims to have been cleared before", Some(&one), cleared, start, "refused");
    let mut lowered = three.entries.clone();
    lowered.entries.get_mut(&entry("c").work).unwrap().changed = 1;
    let lowered = w.forge(1, &three, &lowered, |_| ());
    case("an entry that was there claims to be older", Some(&three), lowered, start, "refused");
    let count = w.forge(1, &one, &same, |s| s.count = 3);
    case("the count is wrong", Some(&one), count, start, "refused");
    let shelves = w.forge(1, &one, &same, |s| s.shelves = BTreeMap::from([(Class::Text, 1)]));
    case("more shelves than the works allow", Some(&one), shelves, start, "refused");
    let late = State { number: 2, previous: one.id, ..one.state.clone() };
    let late = w.sign(1, &late, NOW + 25 * 3_600_000);
    case("dated 25 hours ahead", Some(&one), late, start, "refused");

    let begin = w.keys();
    let emergency = [w.change_after(&begin, 2, None, 7, 8, Some(&two))];
    let after = w.publish(7, Some(&two), &["a", "b", "c", "e"]);
    let thief = after.clone();
    case("an emergency takes a reader back", Some(&three), after.id, (none, &emergency), "taken");
    let planned = [emergency[0], w.change_after(&begin, 2, Some(1), 3, 4, Some(&three))];
    let next = w.publish(3, Some(&three), &["a", "b", "c", "d", "f"]);
    case("a planned change beats an emergency", Some(&after), next.id, (&emergency, &planned), "taken");
    case("a planned change", Some(&three), next.id, (none, &planned), "taken");
    case("the key of an emergency that was beaten goes on", Some(&next), after.id, (&planned, &planned), "behind");
    let old = w.forge(1, &three, &three.entries.clone(), |_| ());
    case("the list's first key goes on after the change", Some(&next), old, (&planned, &planned), "behind");
    let known = Keys::read(&w.all, &w.founding.id(), &planned, &BTreeSet::new()).unwrap().2;
    let back = [planned[0], planned[1], w.change_after(&known, 4, Some(3), 1, 6, Some(&next))];
    let old = w.forge(1, &next, &next.entries.clone(), |s| s.keys = None);
    case(
        "a change names the list's first key again, and does not count",
        Some(&next),
        old,
        (&planned, &back),
        "behind",
    );
    let two_planned = [planned[1], w.change_after(&begin, 2, Some(1), 5, 6, Some(&three))];
    case("two planned changes contradict each other", Some(&three), next.id, (none, &two_planned), "refused");
    let aside = w.publish(1, Some(&one), &["a", "b", "y"]);
    case("the list's first key branches off below the change", Some(&next), aside.id, (&planned, &planned), "behind");
    let silent = w.forge(3, &next, &next.entries.clone(), |s| s.keys = None);
    case("a state does not name the change of key", Some(&next), silent, (&planned, &planned), "refused");
    let again = w.keep_change(&begin, NOW + 1, Some(&three));
    let twice = [planned[1], again];
    case("the same change, signed twice, is one", Some(&three), next.id, (none, &twice), "taken");
    case(
        "a planned change that is final stays, whatever else turns up",
        Some(&three),
        next.id,
        (none, &two_planned),
        "taken",
    );
    let late = State { number: 4, previous: three.id, ..three.state.clone() };
    let late = w.sign(1, &late, NOW + 25 * 3_600_000);
    let late = neforgeso_core::follow::head(&w.all, &begin, &late).unwrap();
    let early = w.forge(1, &late, &late.entries.clone(), |_| ());
    case("a state with a right date after one dated ahead", Some(&three), early, start, "taken");
    let large = w.forge(
        1,
        &three,
        &{
            let mut entries = three.entries.clone();
            entries.entries.values_mut().for_each(|entry| entry.size = 1 << 40);
            entries
        },
        |_| (),
    );
    case("a work of the class text that is too large for it", Some(&three), large, start, "refused");
    let number = w.forge(1, &two, &two.entries, |s| s.number = 4);
    case("the newest state breaks the chain, and the one before it is taken", Some(&one), number, start, "taken");
    case("a fault of the chain makes no contradiction", Some(&three), number, start, "refused");
    let faulty = w.forge(1, &two, &works(&["a"]), |_| ());
    case("the newest state has lost an entry, and the one before it is taken", Some(&one), faulty, start, "taken");
    let joined = w.join(&two, &[&branch], &["a", "b", "c", "x"]);
    case("a contradiction is resolved, seen from the branch it goes on from", Some(&two), joined.id, start, "taken");
    case("a contradiction is resolved, seen from the other branch", Some(&branch), joined.id, start, "taken");
    case("the end of a branch that was joined", Some(&joined), branch.id, start, "behind");
    let lost = w.forge(1, &two, &two.entries, |s| s.resumes = Some(vec![two.id, branch.id]));
    case("a resolution that lost an entry of the other branch", Some(&two), lost, start, "refused");
    let mut old = joined.entries.clone();
    old.entries.get_mut(&entry("x").work).unwrap().changed = 2;
    let old = w.forge(1, &two, &old, |s| s.resumes = Some(vec![two.id, branch.id]));
    case("a resolution in which an entry of the other branch claims to be old", Some(&two), old, start, "refused");
    let third = w.publish(1, Some(&one), &["a", "b", "z"]);
    case(
        "a resolution that lacks a work of a branch it does not name",
        Some(&third),
        joined.id,
        start,
        "contradiction",
    );
    let all = w.publish(1, Some(&joined), &["a", "b", "c", "x", "z"]);
    case("a resolution that has all works of a branch it does not name", Some(&third), all.id, start, "taken");
    case("the own branch goes on while another is known", Some(&two), three.id, start, "contradiction");
    let mut version = serde_json::to_value(&two.state).unwrap();
    version["v"] = json!(1);
    let signer = keys(1);
    let time = Clock::new(device_of(signer.verifying())).now(NOW);
    let version = w.all.keep(&Signed::sign(Event::new(time, 1, None, &version).unwrap(), &signer).unwrap());
    case("a state of a version that is not known", Some(&one), version, start, "refused");
    let mut place = same.clone();
    place.entries.get_mut(&entry("a").work).unwrap().rights[0].place = "pt".into();
    place.entries.get_mut(&entry("a").work).unwrap().rights[0].since = None;
    let place = w.forge(1, &one, &place, |_| ());
    case("a right for a place that is none counts as not cleared", Some(&one), place, start, "taken");
    let void = w.forge(1, &three, &three.entries, |_| ());
    case("the newest state is void, and a reader comes new", None, void, (none, &planned), "taken");
    case("the newest state is void, and the reader is behind", Some(&one), void, (none, &planned), "taken");
    case(
        "two planned changes contradict each other, and a reader comes new",
        None,
        next.id,
        (none, &two_planned),
        "taken",
    );
    case("a bad resolution, seen from before the branches part", Some(&one), lost, start, "contradiction");
    case("a bad resolution, and a reader comes new", None, lost, start, "taken");
    let empty = w.publish(1, Some(&one), &["a", "b", "nobody has this"]);
    case("a branch that is not named, and nobody has its entries", Some(&two), joined.id, start, "taken");
    let parts = w.forge(1, &two, &two.entries, |s| s.parts = 3);
    case("three parts are a fault of the chain, and no contradiction", Some(&three), parts, start, "refused");
    let foreign = w.forge(9, &two, &two.entries, |_| ());
    case("nobody goes back from a state with a foreign key", Some(&one), foreign, start, "refused");
    let mut after_two = |change: &dyn Fn(&mut Value)| raw(&mut w.all, &two, change);
    let version = after_two(&|event| event["v"] = json!("0"));
    case("nobody goes back from a state whose version is a text", Some(&one), version, start, "refused");
    let position = after_two(&|event| event["seq"] = json!(0));
    case("nobody goes back from what is no event", Some(&one), position, start, "refused");
    let below = after_two(&|event| event["number"] = json!(-2));
    case("nobody goes back from a state with a number below 0", Some(&one), below, start, "refused");
    let text = after_two(&|event| event["number"] = json!("3"));
    case("a number that is a text is a fault, and the state before it is taken", Some(&one), text, start, "taken");
    let device = after_two(&|event| event["time"]["device"] = json!(Sha256Hash::of(b"another")));
    case("nobody goes back from an event without a right time", Some(&one), device, start, "refused");
    let bare = after_two(&|event| drop(event.as_object_mut().unwrap().remove("v")));
    case("a state without `v` is a fault, and the state before it is taken", Some(&one), bare, start, "taken");
    let mut odd = two.entries.clone();
    odd.entries.get_mut(&entry("a").work).unwrap().more.insert("other".into(), json!(-1));
    let odd = w.forge(1, &two, &odd, |_| ());
    case("a part with a number below 0, and the state before it is taken", Some(&one), odd, start, "taken");

    // Two branches that each resolve the same contradiction: 2 and its branch, both as 3.
    let here = w.join(&two, &[&branch], &["a", "b", "c", "x"]);
    let there = w.join(&branch, &[&two], &["a", "b", "c", "x"]);
    let there = w.publish(1, Some(&there), &["a", "b", "c", "x"]);
    case("two resolutions, and the other one goes on", Some(&here), there.id, start, "contradiction");
    let on = w.publish(1, Some(&here), &["a", "b", "c", "x"]);
    let on = w.publish(1, Some(&on), &["a", "b", "c", "x"]);
    case("two resolutions, and the first one overtakes again", Some(&there), on.id, start, "contradiction");
    case("two resolutions, seen from before both", Some(&two), on.id, start, "taken");
    case("two resolutions, the other one is known and the own one goes on", Some(&here), on.id, start, "contradiction");
    let both = w.join(&on, &[&there], &["a", "b", "c", "x"]);
    case("a resolution of two resolutions, seen from the one", Some(&on), both.id, start, "taken");
    case("a resolution of two resolutions, seen from the other", Some(&there), both.id, start, "taken");
    let after = w.publish(1, Some(&both), &["a", "b", "c", "x"]);
    case("after two resolutions were resolved, the end of one is settled", Some(&after), there.id, start, "behind");

    // What both branches lead to is no entry from a branch, though a faulty state names them.
    let fork = [w.publish(1, Some(&two), &["a", "b", "c", "p"]), w.publish(1, Some(&two), &["a", "b", "c", "q"])];
    let ends = vec![fork[0].id, fork[1].id];
    let lost = w.forge(1, &fork[0], &fork[0].entries, |s| s.resumes = Some(ends.clone()));
    case("a bad resolution, and the reader goes on to where the branches part", Some(&one), lost, start, "taken");
    let wrong = w.forge(1, &fork[0], &fork[0].entries, |s| (s.number, s.resumes) = (9, Some(ends.clone())));
    case("a resolution with a wrong number, seen from before the branches part", Some(&one), wrong, start, "taken");

    case("a bad resolution, and another branch that parted before is known", Some(&one), lost, start, "contradiction");

    // An end another key signed, and one where only the key beside the event was changed.
    let foreign = w.forge(9, &two, &two.entries, |_| ());
    let named = w.forge(1, &three, &three.entries, |s| s.resumes = Some(vec![three.id, foreign]));
    case(
        "a resolution names an end with a foreign key, and the state before it is taken",
        Some(&two),
        named,
        start,
        "taken",
    );
    let changed = w.forge(1, &two, &works(&["a", "b", "r"]), |_| ());
    let mut object: Value = serde_json::from_slice(&w.all.0[&changed]).unwrap();
    object["key"] = json!(keys(9).verifying().id());
    w.all.0.insert(changed, kernoid_core::to_canonical_vec(&object).unwrap());
    let named = w.forge(1, &three, &three.entries, |s| s.resumes = Some(vec![three.id, changed]));
    case("nobody goes back for an end whose key was exchanged", Some(&two), named, start, "refused");

    let mut later = same.clone();
    let right = &mut later.entries.get_mut(&entry("a").work).unwrap().rights[0];
    (right.status, right.since) = ("unknown".into(), Some(9));
    let later = w.forge(1, &one, &later, |_| ());
    case("any number in `since` of a right that is not cleared", Some(&one), later, start, "taken");

    // Branches the reader knows, and stands before (4.4): it goes on to what all of them share, whichever it sees first.
    let mut known = |name: &str,
                     mine: Option<&Head>,
                     tip: Sha256Hash,
                     others: &[Sha256Hash],
                     (before, now): (&[Sha256Hash], &[Sha256Hash]),
                     expect: &str,
                     (takes, back): (Option<Sha256Hash>, Option<Sha256Hash>)| {
        let mut case = json!({"name": name, "mine": mine.map(|h| h.id), "tip": tip, "changes_before": before, "changes": now,
            "expect": expect});
        if !others.is_empty() {
            case["others"] = json!(others);
        }
        if let Some(takes) = takes {
            case["takes"] = json!(takes);
        }
        if let Some(back) = back {
            case["back"] = json!(back);
        }
        cases.push(case);
    };
    let [p, q] = &fork;
    let to_two = (Some(two.id), None);
    known(
        "the branches part later, and the reader goes on to there",
        Some(&one),
        p.id,
        &[q.id],
        start,
        "taken",
        to_two,
    );
    known("the same, and the other branch comes first", Some(&one), q.id, &[p.id], start, "taken", to_two);
    known("the same, and the source stands where they part", Some(&one), two.id, &[p.id, q.id], start, "taken", to_two);
    known("the reader stands where the branches part", Some(&two), p.id, &[q.id], start, "contradiction", (None, None));
    let all = [q.id, branch.id];
    known("a third branch parts where the reader stands", Some(&one), p.id, &all, start, "contradiction", (None, None));
    for (name, tip, other) in [
        ("two resolutions are known, seen from before the branches part", on.id, there.id),
        ("the same, and the other resolution comes first", there.id, on.id),
    ] {
        known(name, Some(&one), tip, &[other], start, "contradiction", (None, None));
    }
    // A state at fault after the end of a branch hides nothing of the branch.
    let hidden = w.forge(1, q, &q.entries, |s| s.number = 9);
    known("the other branch ends with a fault of the chain", Some(&one), p.id, &[hidden], start, "taken", to_two);
    known("the same, and it comes first", Some(&one), hidden, &[p.id], start, "taken", to_two);
    // Nor does a resolution at fault hide the branches it was to join, whoever names it, or that one of them goes on to a
    // fault (4.3, 4.4).
    known("another branch ends with a resolution at fault", Some(&one), p.id, &[wrong], start, "taken", to_two);
    let bad_end = vec![p.id, hidden];
    let wrong = w.forge(1, p, &p.entries, |s| (s.number, s.resumes) = (9, Some(bad_end.clone())));
    known("a resolution names an end with a fault of the chain", Some(&one), wrong, &[], start, "taken", to_two);
    known("the same, and only another branch ends with it", Some(&one), p.id, &[wrong], start, "taken", to_two);
    known(
        "a branch ends with a resolution whose content is at fault",
        Some(&one),
        p.id,
        &[lost],
        start,
        "taken",
        to_two,
    );
    let bad = w.forge(1, &two, &works(&["a"]), |_| ());
    let bad = neforgeso_core::follow::head(&w.all, &begin, &bad).unwrap();
    let names = ["a", "b", "c"];
    let parted = [w.publish(1, Some(&bad), &[&names[..], &["s"]].concat()), w.publish(1, Some(&bad), &names)];
    known(
        "the branches part at a faulty state, and the one before it is taken",
        Some(&one),
        parted[0].id,
        &[parted[1].id],
        start,
        "taken",
        to_two,
    );

    // One end settles another that it does not name. Whoever names the faulty state, the reader takes that end (4.3).
    let side = w.publish(1, Some(&two), &["a", "b", "c", "w"]);
    let settles = w.join(p, &[&side], &["a", "b", "c", "p", "q", "w"]);
    let over = vec![settles.id, q.id];
    let over = w.forge(1, &settles, &settles.entries, |s| (s.number, s.resumes) = (9, Some(over)));
    let to_it = (Some(settles.id), None);
    known("one end a bad resolution names settles the other", Some(&two), over, &[], start, "taken", to_it);
    known("the same, and another source names it", Some(&two), settles.id, &[over], start, "taken", to_it);

    // A resolution names an end that nobody has: the others are ends all the same, whether it is at fault or not (4.4).
    let gone = w.publish(1, Some(&two), &["a", "b", "c", "nobody has this state"]);
    let half = w.join(p, &[&gone], &["a", "b", "c", "p", "nobody has this state"]);
    let more = w.publish(1, Some(&half), &["a", "b", "c", "p", "nobody has this state"]);
    w.all.0.remove(&gone.id);
    known("another branch joins an end that is missing", Some(&one), q.id, &[half.id], start, "taken", to_two);
    known("the same, and it goes on", Some(&one), q.id, &[more.id], start, "taken", to_two);
    known("the newest state joins an end that is missing", Some(&one), half.id, &[], start, "refused", (None, None));

    // Every id in a `resumes` of a wrong form is an end.
    let ends = json!([p.id, q.id, 7]);
    let odd = raw(&mut w.all, p, &|event| event["resumes"] = ends.clone());
    known("a resolution with a number among its ends", Some(&one), odd, &[], start, "taken", to_two);
    known("the same, and another source names it", Some(&one), p.id, &[odd], start, "taken", to_two);

    // An end whose parts make no list has no works. One that only lost some has (4.4).
    let works_of_it = {
        let mut works = works(&["a", "b", "c", "in no list"]);
        works.renew(3, Some(&two.entries));
        works
    };
    let no_list = w.forge(1, &two, &works_of_it, |s| s.count = 9);
    let drops = w.forge(1, p, &p.entries, |s| s.resumes = Some(vec![p.id, no_list]));
    known("a resolution lacks a work of an end that is no list", Some(p), drops, &[], start, "taken", (None, None));
    let mut fewer = works_of_it.clone();
    fewer.entries.remove(&entry("a").work);
    let fewer = w.forge(1, &two, &fewer, |_| ());
    let drops = w.forge(1, p, &p.entries, |s| s.resumes = Some(vec![p.id, fewer]));
    known("a resolution lacks a work of an end that lost another", Some(p), drops, &[], start, "refused", (None, None));

    // If `resumes` goes on from such an end, what is new is told from the last state that is a list.
    let from_it = State { number: 3, ..two.state.clone() };
    let from_it = Head { id: no_list, state: from_it, ..two.clone() };
    let mut both_works = p.entries.clone();
    both_works.entries.extend(works_of_it.entries.clone());
    let old = w.forge(1, &from_it, &both_works, |s| s.resumes = Some(vec![no_list, p.id]));
    known(
        "a resolution goes on from no list, and a work claims to be old",
        Some(p),
        old,
        &[],
        start,
        "contradiction",
        (None, None),
    );
    both_works.renew(4, Some(&two.entries));
    for entry in both_works.entries.values_mut().filter(|entry| entry.changed == 3) {
        (entry.changed, entry.rights[0].since) = (4, Some(4));
    }
    let new = w.forge(1, &from_it, &both_works, |s| s.resumes = Some(vec![no_list, p.id]));
    known("the same, and the work is new", Some(p), new, &[], start, "taken", (None, None));

    // One end answers the others: it leads to them, also by `resumes`, and has no fault (4.4).
    let joins = w.join(&two, &[q], &["a", "b", "c", "q"]);
    let over = vec![q.id, joins.id];
    let over = w.forge(1, q, &q.entries, |s| (s.number, s.resumes) = (9, Some(over)));
    let to_q = (Some(q.id), None);
    known("a bad resolution names an end and another that joined it", Some(&one), over, &[], start, "taken", to_q);
    known("the same, and another source names it", Some(&one), q.id, &[over], start, "taken", to_q);
    let over = vec![two.id, branch.id, here.id];
    let over = w.forge(1, &two, &works(&["a"]), |s| (s.number, s.resumes) = (here.state.number + 1, Some(over)));
    known("one end leads to where it stands and joins the third", Some(&one), over, &[], start, "taken", to_two);
    known("the same, and another source names it", Some(&one), two.id, &[over], start, "taken", to_two);
    let bad = w.forge(1, &one, &works(&["b"]), |s| (s.number, s.resumes) = (3, Some(vec![one.id, two.id])));
    known("a resolution at fault settles nothing", Some(&one), two.id, &[bad], start, "contradiction", (None, None));
    // It answers an end only if it has every work of it: one dropped on the way would be lost without notice.
    let x = w.publish(1, Some(&one), &["a", "b", "x"]);
    let dropped = w.forge(1, &x, &one.entries, |_| ());
    let dropped = neforgeso_core::follow::head(&w.all, &begin, &dropped).unwrap();
    let over = w.join(&dropped, &[&two], &["a", "b", "c"]);
    let name = "an end answers the others, but lacks a work of one";
    known(name, Some(&one), dropped.id, &[x.id, two.id, over.id], start, "taken", (Some(x.id), None));
    // Nobody can tell whether it is at fault: its entries are missing.
    let unknown = w.join(p, &[q], &["a", "b", "c", "p", "q", "nobody has these entries"]);
    w.all.0.remove(&unknown.state.index);
    known(
        "another branch ends with a resolution without entries",
        Some(&one),
        q.id,
        &[unknown.id],
        start,
        "taken",
        to_two,
    );

    // An end that was joined while nobody had its entries, and then they turn up (4.4).
    let gone = w.publish(1, Some(&two), &["a", "b", "c", "t"]);
    let names = ["a", "b", "c", "d"];
    let joined = w.forge(1, &three, &three.entries, |s| s.resumes = Some(vec![three.id, gone.id]));
    let joined = neforgeso_core::follow::head(&w.all, &begin, &joined).unwrap();
    let lacks = w.publish(1, Some(&joined), &names);
    known(
        "the entries of an end turn up, and the next state lacks one",
        Some(&joined),
        lacks.id,
        &[gone.id],
        start,
        "refused",
        (None, None),
    );
    let has = w.publish(1, Some(&lacks), &["a", "b", "c", "d", "t"]);
    known(
        "the entries of an end turn up, and a later state has them",
        Some(&joined),
        has.id,
        &[gone.id],
        start,
        "taken",
        (None, None),
    );

    // The state of a key whose change does not count is void (4.3, 4.5).
    let to_three = (Some(three.id), None);
    let beaten: (&[Sha256Hash], &[Sha256Hash]) = (none, &planned);
    known(
        "the key of a beaten emergency signed the newest state, and a reader comes new",
        None,
        thief.id,
        &[],
        beaten,
        "taken",
        to_three,
    );
    known(
        "the key of a beaten emergency signed the newest state, and the reader is behind",
        Some(&one),
        thief.id,
        &[],
        beaten,
        "taken",
        to_three,
    );
    known(
        "the reader took a state of the beaten emergency",
        Some(&thief),
        thief.id,
        &[],
        (&emergency, &planned),
        "behind",
        (None, Some(three.id)),
    );
    let foreign = w.forge(9, &thief, &thief.entries, |_| ());
    known(
        "the same, and the newest state has a foreign key",
        Some(&thief),
        foreign,
        &[],
        (&emergency, &planned),
        "refused",
        (None, Some(three.id)),
    );
    let on = w.forge(3, &thief, &thief.entries, |s| s.keys = Some(planned[1]));
    known("the new key goes on from a state of the beaten emergency", Some(&one), on, &[], beaten, "taken", to_three);

    // A change whose last state is none of this list does not count (4.5).
    let stranger = w.forge(9, &two, &two.entries, |_| ());
    let stranger = neforgeso_core::follow::taken(&w.all, &stranger).unwrap();
    let wrong = w.change_after(&begin, 2, None, 11, 12, Some(&stranger));
    known(
        "a change names a last state with a foreign key",
        Some(&one),
        three.id,
        &[],
        (none, &[wrong]),
        "taken",
        (None, None),
    );
    let void = w.forge(11, &stranger, &stranger.entries, |s| s.keys = Some(wrong));
    known(
        "a state of that change, and no change counts",
        Some(&one),
        void,
        &[],
        (none, &[wrong]),
        "refused",
        (None, None),
    );
    known(
        "a state of that change, and another change counts",
        Some(&one),
        void,
        &[],
        (none, &[wrong, planned[1]]),
        "taken",
        to_three,
    );
    let other = w.forge(1, &two, &two.entries, |s| s.list = Sha256Hash::of(b"another list"));
    let other = neforgeso_core::follow::taken(&w.all, &other).unwrap();
    let wrong = w.change_after(&begin, 2, Some(1), 13, 14, Some(&other));
    known(
        "a change names a last state of another list",
        Some(&one),
        three.id,
        &[],
        (none, &[wrong]),
        "taken",
        (None, None),
    );
    let wrong = w.change_after(&begin, 2, Some(1), 15, 16, Some(&Head { id: planned[1], ..three.clone() }));
    known(
        "a change names as its last state what is none",
        Some(&one),
        three.id,
        &[],
        (none, &[wrong]),
        "taken",
        (None, None),
    );
    let wrong = w.change_after(&begin, 2, Some(1), 17, 18, Some(&thief));
    known(
        "a change names a last state of a beaten emergency",
        Some(&one),
        three.id,
        &[],
        (none, &[emergency[0], wrong]),
        "taken",
        to_two,
    );
    let lost = w.publish(1, Some(&three), &["a", "b", "c", "d", "u"]);
    let missing = w.change_after(&begin, 2, Some(1), 19, 20, Some(&lost));
    known(
        "the last state a change names cannot be had",
        Some(&one),
        three.id,
        &[],
        (none, &[missing]),
        "refused",
        (None, None),
    );

    // Two changes that contradict each other: every reader goes to what both let count (4.5, rule 4).
    let early = w.change_after(&begin, 2, Some(1), 21, 22, Some(&two));
    let both = [planned[1], early];
    let four = w.publish(1, Some(&three), &["a", "b", "c", "d", "v"]);
    let to = |back: &Head| (None, Some(back.id));
    known(
        "two changes let different states count, and the reader has a later one",
        Some(&four),
        next.id,
        &[],
        (none, &both),
        "refused",
        to(&two),
    );
    known(
        "the same, and the reader knew the one change before",
        Some(&three),
        next.id,
        &[],
        (&planned[1..], &both),
        "refused",
        to(&two),
    );
    known(
        "the same, and the reader knew the other change before",
        Some(&two),
        next.id,
        &[],
        (&both[1..], &both),
        "refused",
        (None, None),
    );
    known("the same, and the reader is behind", Some(&one), next.id, &[], (none, &both), "taken", to_two);
    known("the same, and a reader comes new", None, next.id, &[], (none, &both), "taken", to_two);
    known(
        "the same, and the reader has a state of a new key",
        Some(&next),
        next.id,
        &[],
        (&planned[1..], &both),
        "refused",
        (None, None),
    );
    // What both let count ends with a resolution that lost a work of a branch: nobody goes there.
    let robbed = w.publish(1, Some(&two), &["a", "b", "lost in a resolution"]);
    let lossy = w.forge(1, &three, &three.entries, |s| s.resumes = Some(vec![three.id, robbed.id]));
    let lossy = neforgeso_core::follow::head(&w.all, &begin, &lossy).unwrap();
    let later = w.publish(1, Some(&lossy), &["a", "b", "c", "lost in a resolution"]);
    let (short, long) = (
        w.change_after(&begin, 2, Some(1), 23, 24, Some(&lossy)),
        w.change_after(&begin, 2, Some(1), 25, 26, Some(&later)),
    );
    let (both, back) = ([short, long], (None, Some(three.id)));
    let name = "both changes let a resolution count that lost a work";
    known(name, Some(&later), later.id, &[], (none, &both), "refused", back);
    let name = "the same, and the reader knew the one change before";
    known(&format!("{name}, with a resolution"), Some(&lossy), later.id, &[], (&both[..1], &both), "refused", back);
    known(
        "the same, and the reader comes from before the resolution",
        Some(&three),
        later.id,
        &[],
        (none, &both),
        "refused",
        (None, None),
    );
    let good = (Some(three.id), None);
    known("the same, and a reader comes new, who would take it", None, later.id, &[], (none, &both), "taken", good);
    let gone = [planned[1], missing];
    known(
        "one of two changes names a last state that cannot be had",
        Some(&four),
        next.id,
        &[],
        (none, &gone),
        "refused",
        (None, None),
    );
    w.all.0.remove(&lost.id);

    // The last state a change names is at fault. The change counts all the same, and the reader goes to a good one (4.3 to 4.5).
    let of = |id: Sha256Hash| Head { id, ..two.clone() };
    let formless = raw(&mut w.all, &two, &|event| event["resumes"] = json!(7));
    let change = w.change_after(&begin, 2, Some(1), 27, 28, Some(&of(formless)));
    let changes: (&[Sha256Hash], &[Sha256Hash]) = (none, &[change]);
    known("the last state a change names has a wrong form", None, formless, &[], changes, "taken", to_two);
    known(
        "the same, and the reader has one that became void",
        Some(&three),
        formless,
        &[],
        changes,
        "refused",
        to(&two),
    );
    let mut short = three.entries.clone();
    short.entries.remove(&entry("a").work);
    for (nth, name, count, entries) in
        [(0, "has a wrong count", 9, &three.entries), (1, "lost a work", short.entries.len() as u64, &short)]
    {
        let last = w.forge(1, &two, entries, |s| s.count = count);
        let change = w.change_after(&begin, 2, Some(1), 29 + 2 * nth, 30 + 2 * nth, Some(&of(last)));
        let after = w.forge(1, &Head { id: last, ..three.clone() }, &three.entries, |_| ());
        let after = neforgeso_core::follow::head(&w.all, &begin, &after).unwrap();
        let name = format!("the last state a change names {name}, and the reader has one after it");
        known(&name, Some(&after), last, &[], (none, &[change]), "refused", to(&two));
    }
    // The last state joined an end that is missing. To go back to it, only what `previous` leads to is needed.
    let side = w.publish(1, Some(&two), &["a", "b", "c", "on a branch nobody has"]);
    let last = w.join(&three, &[&side], &["a", "b", "c", "d", "on a branch nobody has"]);
    let after = w.publish(1, Some(&last), &["a", "b", "c", "d", "on a branch nobody has"]);
    let change = w.change_after(&begin, 2, Some(1), 37, 38, Some(&last));
    w.all.0.remove(&side.id);
    let name = "the last state a change names joined an end that is missing";
    known(name, Some(&after), last.id, &[], (none, &[change]), "same", to(&last));
    // No entry names a state after its own, also if the state before had the same.
    let mut ahead = w.publish(1, Some(&two), &["a", "b", "c", "ahead"]).entries;
    for entry in ahead.entries.values_mut().filter(|entry| entry.changed == 3) {
        (entry.changed, entry.rights[0].since) = (9, Some(9));
    }
    let first = w.forge(1, &two, &ahead, |_| ());
    let first = neforgeso_core::follow::head(&w.all, &begin, &first).unwrap();
    let second = w.forge(1, &first, &ahead, |_| ());
    let second = neforgeso_core::follow::head(&w.all, &begin, &second).unwrap();
    let change = w.change_after(&begin, 2, Some(1), 39, 40, Some(&second));
    let name = "the last state a change names and the one before it have an entry of a later state";
    known(name, Some(&three), second.id, &[], (none, &[change]), "refused", to(&two));
    // Good is what somebody takes from the newest good state: whoever lost a work stays out until it is there again.
    let mut fewer = two.entries.clone();
    fewer.entries.remove(&entry("c").work);
    let lost = w.forge(1, &two, &fewer, |_| ());
    let lost = neforgeso_core::follow::head(&w.all, &begin, &lost).unwrap();
    let on = w.publish(1, Some(&lost), &["a", "b"]);
    let later = w.publish(1, Some(&on), &["a", "b", "e"]);
    let change = [41, 43].map(|seed| w.change_after(&begin, 2, Some(1), seed, seed + 1, Some(&later)));
    let one_change = (none, &change[..1]);
    let to_good = (Some(two.id), None);
    known(
        "a work was lost two states before the last one",
        Some(&three),
        later.id,
        &[],
        one_change,
        "refused",
        to(&two),
    );
    known("the same, and two changes name it", Some(&three), later.id, &[], (none, &change), "refused", to(&two));
    known(
        "the same, and a reader comes new, for whom no state is at fault",
        None,
        later.id,
        &[],
        (none, &change),
        "taken",
        to_good,
    );
    known("the same, and the reader came new before", Some(&on), later.id, &[], (none, &change), "refused", to(&two));
    known(
        "the same, and the reader heard of one change first",
        Some(&two),
        later.id,
        &[],
        (&change[..1], &change),
        "refused",
        (None, None),
    );
    let again = w.publish(1, Some(&later), &["a", "b", "c", "e"]);
    let change = w.change_after(&begin, 2, Some(1), 45, 46, Some(&again));
    known(
        "the work is there again, and the last state is good",
        Some(&three),
        again.id,
        &[],
        (none, &[change]),
        "same",
        to(&again),
    );
    // Nobody can have the entries of a state between: it is passed over.
    let gap = w.publish(1, Some(&two), &["a", "b", "c", "only between"]);
    let over = w.publish(1, Some(&gap), &["a", "b", "c", "f"]);
    let short = w.publish(1, Some(&gap), &["a", "b", "f"]);
    w.all.0.remove(&gap.state.index);
    let change = [47, 49]
        .map(|seed| w.change_after(&begin, 2, Some(1), seed, seed + 1, Some(if seed == 47 { &over } else { &short })));
    let name = "the entries before the last state are missing, and it is good";
    known(name, Some(&three), over.id, &[], (none, &change[..1]), "same", to(&over));
    let name = "the entries before the last state are missing, and it lost a work, so nobody can tell";
    known(name, Some(&three), short.id, &[], (none, &change[1..]), "refused", (None, None));
    // A state that `previous` leads to is missing: nobody begins anew for that.
    let away = w.publish(1, Some(&two), &["a", "b", "c", "away"]);
    let bad = w.forge(1, &away, &away.entries, |s| s.count = 9);
    let bad_one = neforgeso_core::follow::stands(&w.all, &begin, &bad);
    assert!(bad_one, "only its content is at fault");
    let good = w.publish(1, Some(&away), &["a", "b", "c", "away", "g"]);
    w.all.0.remove(&away.id);
    let mut state = good.clone();
    state.id = bad;
    let change =
        [(51, &state), (53, &good)].map(|(seed, last)| w.change_after(&begin, 2, Some(1), seed, seed + 1, Some(last)));
    let name = "a state before the last one is missing, and the last one is at fault";
    known(name, Some(&three), bad, &[], (none, &change[..1]), "refused", (None, None));
    let name = "a state before the last one is missing, and the last one is good";
    known(name, Some(&three), good.id, &[], (none, &change[1..]), "refused", (None, None));
    // That a state is void shows from what `last` leads to, whatever is missing behind it.
    let change = w.change_after(&begin, 2, Some(1), 55, 56, Some(&three));
    let name = "a state is void, and the one before it is missing";
    known(name, Some(&two), good.id, &[], (none, &[change]), "taken", (Some(three.id), None));
    // A state whose `resumes` names an end twice is wrong, whatever is missing behind another end.
    let lacks = w.publish(1, Some(&one), &["a", "lacks"]);
    let after = w.publish(1, Some(&lacks), &["a", "lacks", "after"]);
    w.all.0.remove(&lacks.id);
    let ends = vec![two.id, after.id, two.id];
    let twice = w.forge(1, &two, &two.entries, |s| (s.number, s.resumes) = (4, Some(ends)));
    let change = w.change_after(&begin, 2, Some(1), 57, 58, Some(&of(twice)));
    let to_two = (Some(two.id), None);
    let name = "a wrong `resumes`, behind one end something is missing, and a change of key makes that end void";
    known(name, Some(&one), twice, &[], (none, &[change]), "taken", to_two);
    let name = "the same, and the reader goes back";
    known(name, Some(&three), twice, &[], (none, &[change]), "refused", to(&two));
    let name = "the same without a change, so the reader needs that end";
    known(name, Some(&one), twice, &[], (none, none), "refused", (None, None));
    known("the same, and the reader comes new", None, twice, &[], (none, none), "taken", to_two);
    let ends = vec![twice, two.id, twice];
    let nested = w.forge(1, &of(twice), &two.entries, |s| (s.number, s.resumes) = (5, Some(ends)));
    let change = w.change_after(&begin, 2, Some(1), 59, 60, Some(&of(nested)));
    let name = "the same with a change, and a state after it that is wrong in the same way";
    known(name, Some(&one), nested, &[], (none, &[change]), "taken", to_two);
    // An entry changed on the way over a resolution that nobody could take.
    let side = w.publish(1, Some(&one), &["a", "x"]);
    let side = w.publish(1, Some(&side), &["a", "x"]);
    let ends = vec![two.id, side.id];
    let lost = w.forge(1, &two, &two.entries, |s| (s.number, s.resumes) = (4, Some(ends)));
    let mut entries = two.entries.clone();
    entries.entries.insert(entry("x").work, entry("x"));
    entries.renew(5, Some(&two.entries));
    for (changed, expect, takes) in [(3, "before the resolution", Some(two.id)), (4, "of the resolution", None)] {
        let a = entries.entries.get_mut(&entry("a").work).unwrap();
        a.changed = changed;
        let repaired = w.forge(1, &of(lost), &entries, |s| s.number = 5);
        let name = format!("an entry changed after a skipped resolution, with the number {expect}");
        known(&name, None, repaired, &[], (none, none), "taken", (takes.or(Some(repaired)), None));
    }
    let ends = vec![two.id, side.id];
    entries.entries.get_mut(&entry("a").work).unwrap().changed = 3;
    for entry in entries.entries.values_mut().filter(|entry| entry.changed == 5) {
        (entry.changed, entry.rights[0].since) = (4, Some(4));
    }
    let lowered = w.forge(1, &two, &entries, |s| (s.number, s.resumes) = (4, Some(ends)));
    known(
        "a resolution that changes an entry with a number before its own",
        None,
        lowered,
        &[],
        (none, none),
        "taken",
        to_two,
    );
    // Nobody goes back for a state dated ahead, whatever its content is.
    let ahead = State { number: 4, previous: three.id, count: 9, ..three.state.clone() };
    let ahead = w.sign(1, &ahead, NOW + 25 * 3_600_000);
    known(
        "a state is dated ahead, and its content is at fault",
        Some(&two),
        ahead,
        &[],
        (none, none),
        "refused",
        (None, None),
    );
    let change = w.change_after(&begin, 2, Some(1), 61, 62, Some(&of(ahead)));
    let name = "the same, and a change of key names it as the last state";
    known(name, Some(&branch), ahead, &[], (none, &[change]), "refused", (None, None));
    known("the newest state itself is missing", Some(&two), lacks.id, &[], (none, none), "refused", (None, None));
    // `after` goes on from the missing one and is void, and the new key goes on from it instead of from `last`.
    let change = w.change_after(&begin, 2, Some(1), 63, 64, Some(&two));
    let order = w.forge(63, &after, &after.entries, |s| s.keys = Some(change));
    let name = "the new key goes on from a void state, behind which something is missing";
    known(name, None, order, &[], (none, &[change]), "taken", to_two);
    // The faulty state names an end that the state before it leads to. A work of that one was lost before, but nobody stands there.
    let fewer = w.publish(1, Some(&one), &["a", "l"]);
    let without = w.forge(1, &fewer, &one.entries, |_| ());
    let without = neforgeso_core::follow::head(&w.all, &begin, &without).unwrap();
    let ends = vec![without.id, fewer.id];
    let wrong = w.forge(1, &without, &one.entries, |s| (s.count, s.resumes) = (9, Some(ends)));
    let name = "a faulty state names an end in its own line, of which a work was lost";
    known(name, Some(&one), wrong, &[], (none, none), "taken", (Some(without.id), None));
    // What both changes let count ends with a bad resolution. Its other ends are void, so nothing holds the reader back.
    let ends = vec![fork[0].id, fork[1].id];
    let bad = w.forge(1, &fork[0], &fork[0].entries, |s| (s.number, s.resumes) = (9, Some(ends)));
    let both = [33, 35].map(|seed| w.change_after(&begin, 2, Some(1), seed, seed + 1, Some(&of(bad))));
    let to_end = (Some(fork[0].id), None);
    known("both changes name a bad resolution as the last state", Some(&two), bad, &[], (none, &both), "taken", to_end);
    // Before these ends something is missing. No state up to number 100 has an `earlier`, whatever that is; and where the one
    // it should name is there, nothing before that matters. Else nobody can tell.
    let unseen = |name: &str| Sha256Hash::of(name.as_bytes());
    let low = w.forge(1, &two, &two.entries, |s| (s.number, s.previous, s.earlier) = (4, unseen("3rd"), Some(one.id)));
    let hundred = w.forge(1, &two, &two.entries, |s| (s.number, s.previous) = (200, unseen("199th")));
    let mut next = |number, previous, earlier| {
        w.forge(1, &two, &two.entries, |s| (s.number, s.previous, s.earlier) = (number, previous, Some(earlier)))
    };
    let right = next(201, hundred, hundred);
    let (wrong, far) = (next(201, hundred, one.id), next(202, right, one.id));
    let untold = next(201, unseen("200th"), one.id);
    for (name, end, number, told) in [
        ("an end with a number below 100 has an `earlier`", low, 5, true),
        ("an end does not name the 200th state, which is there", wrong, 202, true),
        ("an end does not name the 200th state, which is two before it", far, 203, true),
        ("an end names the 200th state, and the one before that is missing", right, 202, false),
        ("an end may name a wrong state, but the 200th is missing", untold, 202, false),
    ] {
        let ends = vec![three.id, end];
        let tip = w.forge(1, &three, &three.entries, |s| (s.number, s.resumes) = (number, Some(ends)));
        let (expect, takes) = if told { ("taken", Some(three.id)) } else { ("refused", None) };
        known(&format!("{name}, and a reader comes new"), None, tip, &[], (none, none), expect, (takes, None));
    }
    // The end of a joined branch is missing. Whoever goes back does without it, and whoever comes new only if two changes of key
    // contradict each other. If the resolution itself is not good, the way on from before it needs the end.
    let side = w.publish(1, Some(&two), &["a", "b", "c", "nobody has this end"]);
    let joined = w.join(&three, &[&side], &["a", "b", "c", "d", "nobody has this end"]);
    let after = w.publish(1, Some(&joined), &["a", "b", "c", "d", "nobody has this end", "e"]);
    let lost = w.forge(1, &three, &two.entries, |s| {
        (s.number, s.resumes) = (joined.state.number, joined.state.resumes.clone());
    });
    let lost = Head { id: lost, ..joined.clone() };
    let later = w.publish(1, Some(&lost), &["a", "b", "c", "d", "nobody has this end"]);
    w.all.0.remove(&side.id);
    known(
        "a reader is offered a resolution, and an end is missing",
        Some(&three),
        joined.id,
        &[],
        (none, none),
        "refused",
        (None, None),
    );
    let both = [65, 67].map(|seed| w.change_after(&begin, 2, Some(1), seed, seed + 1, Some(&joined)));
    let name = "an end is missing, a change of key makes the newest state void, and a reader comes new";
    known(name, None, after.id, &[], (none, &both[..1]), "refused", (None, None));
    let name = "the same with two changes that contradict each other";
    known(name, None, after.id, &[], (none, &both), "taken", (Some(joined.id), None));
    let change = w.change_after(&begin, 2, Some(1), 69, 70, Some(&lost));
    let tip = w.forge(69, &lost, &later.entries, |s| s.keys = Some(change));
    let name = "an end is missing, and the last state lost a work: back before it, and not on from there";
    known(name, Some(&later), tip, &[], (none, &[change]), "refused", to(&three));

    for case in &mut cases {
        match case["name"].as_str().unwrap() {
            "an emergency takes a reader back" => case["back"] = json!(two.id),
            "a planned change beats an emergency" => case["back"] = json!(three.id),
            "a planned change that is final stays, whatever else turns up" => case["finals"] = json!([planned[1]]),
            "the newest state breaks the chain, and the one before it is taken"
            | "the newest state has lost an entry, and the one before it is taken" => case["takes"] = json!(two.id),
            "the own branch goes on while another is known" => case["others"] = json!([branch.id]),
            "the newest state is void, and a reader comes new"
            | "the newest state is void, and the reader is behind"
            | "two planned changes contradict each other, and a reader comes new" => case["takes"] = json!(three.id),
            "a number that is a text is a fault, and the state before it is taken"
            | "a state without `v` is a fault, and the state before it is taken"
            | "a part with a number below 0, and the state before it is taken"
            | "a bad resolution, and the reader goes on to where the branches part"
            | "a resolution with a wrong number, seen from before the branches part" => case["takes"] = json!(two.id),
            "a bad resolution, and another branch that parted before is known" => case["others"] = json!([branch.id]),
            "a resolution names an end with a foreign key, and the state before it is taken" => {
                case["takes"] = json!(three.id);
            }
            "two resolutions, the other one is known and the own one goes on" => case["others"] = json!([there.id]),
            "a bad resolution, and a reader comes new" => case["takes"] = json!(two.id),
            "a branch that is not named, and nobody has its entries" => case["others"] = json!([branch.id, empty.id]),
            _ => {}
        }
    }

    w.all.0.remove(&empty.state.index);
    // Signatures are random: those of objects that are there already stay, so that a change shows what is new.
    let before: Value = serde_json::from_slice(&fs::read(VECTORS).unwrap()).unwrap();
    let mut signed = Map::new();
    let mut bytes = Map::new();
    for (hash, content) in &w.all.0 {
        let value: Value = serde_json::from_slice(content).unwrap();
        if value.is_array() {
            bytes.insert(hash.to_string(), String::from_utf8(content.clone()).unwrap().into());
        } else {
            let hash = hash.to_string();
            signed.insert(hash.clone(), before["signed"].get(&hash).cloned().unwrap_or(value));
        }
    }
    let about = "What a reader of the list that stands at `mine` does with the state `tip`, once it knows `changes` \
        (protocol, 4.3 to 4.6). `back`: where changes of key take it first. `bytes` are texts, hashed as they are; `signed` are objects, \
        named by the id of their event. `finals`: changes the reader has followed for so long that they are final. \
        `others`: ends of other branches the reader knows. `takes`: the state taken, if it is not `tip`.";
    let file = json!({"about": about, "v": 0, "now_ms": NOW, "list": w.founding.id(), "cases": cases, "signed": signed,
        "bytes": bytes});
    fs::write(VECTORS, serde_json::to_string_pretty(&file).unwrap() + "\n").unwrap();
}
