// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a reader takes over and what it refuses, played through with a keeper, a thief and a stale copy.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};

use kernoid_core::{
    Sha256Hash,
    log::{Clock, Event},
};
use kernoid_crypt::{
    pq::HybridKeys,
    signed::{Signed, device_of},
};
use neforgeso_core::{
    Source,
    catalogue::{Catalogue, Class, ContentError, Entry, Right},
    follow::{Followed, Head, Outcome, Refused, follow, own},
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
        let published = publish(&keys(seed), &self.keys(), &self.founding, head, works(names), NOW);
        self.keep(published)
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
        follow(&self.all, &self.keys(), mine, tip, NOW)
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
    assert_eq!(w.follow(None, &wrong), Err(Refused::Earlier(203)));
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
    let resumes = w.forge(1, &one, &good, |s| s.resumes = Some(vec![]));
    assert_eq!(w.follow(Some(&one), &resumes), Err(Refused::Resumes(2)));

    let late = State { number: 2, previous: one.id, ..one.state.clone() };
    let late = w.sign(1, &late, NOW + 25 * 3_600_000);
    assert_eq!(w.follow(Some(&one), &late), Err(Refused::Future(2)));

    // The signature of another object under this id.
    let mut swapped = w.all.clone();
    swapped.0.insert(foreign, w.all.0[&one.id].clone());
    assert_eq!(follow(&swapped, &w.keys(), Some(&one), &foreign, NOW), Err(Refused::List(ListError::Other("state"))));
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
    assert_eq!(followed, Followed { outcome: Outcome::Behind, back: Some(Some(Box::new(two.clone()))) });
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
    assert_eq!(w.follow(Some(&two), &thief.id), Err(Refused::ForeignKey(2)));
    // Two planned ones: the list stands still.
    w.change_after(&start, 2, Some(1), 5, 6, Some(&one));
    assert_eq!(w.keys().disputed.len(), 2);
    assert_eq!(w.follow(Some(&one), &two.id), Err(Refused::KeysDisputed));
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
    assert_eq!(w.keys(), start);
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
        assert_eq!(follow(&w.all, &keys, Some(&two), &two.id, NOW).unwrap().outcome, Outcome::Same);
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
    let two = publish(&keys(1), &w.keys(), &w.founding, Some(&one), works(&["a", "b"]), late);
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
        },
    }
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
        let result = follow(&all, &keys, mine.as_ref(), &id(&case["tip"]).unwrap(), now);
        assert_eq!(said(&result), case["expect"], "{}: {result:?}", case["name"]);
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
    case("an emergency takes a reader back", Some(&three), after.id, (none, &emergency), "taken");
    let planned = [emergency[0], w.change_after(&begin, 2, Some(1), 3, 4, Some(&three))];
    let next = w.publish(3, Some(&three), &["a", "b", "c", "d", "f"]);
    case("a planned change beats an emergency", Some(&after), next.id, (&emergency, &planned), "taken");
    case("a planned change", Some(&three), next.id, (none, &planned), "taken");
    case("the old key goes on after the change", Some(&next), after.id, (&planned, &planned), "refused");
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
    for case in &mut cases {
        match case["name"].as_str().unwrap() {
            "an emergency takes a reader back" | "a planned change beats an emergency" => case["back"] = json!(two.id),
            "a planned change that is final stays, whatever else turns up" => case["finals"] = json!([planned[1]]),
            _ => {}
        }
    }

    let mut signed = Map::new();
    let mut bytes = Map::new();
    for (hash, content) in &w.all.0 {
        let value: Value = serde_json::from_slice(content).unwrap();
        if value.is_array() {
            bytes.insert(hash.to_string(), String::from_utf8(content.clone()).unwrap().into());
        } else {
            signed.insert(hash.to_string(), value);
        }
    }
    let about = "What a reader of the list that stands at `mine` does with the state `tip`, once it knows `changes` \
        (protocol, 4.3 to 4.6). `back`: where changes of key take it first. `bytes` are texts, hashed as they are; `signed` are objects, \
        named by the id of their event. `finals`: changes the reader has followed for so long that they are final.";
    let file = json!({"about": about, "v": 0, "now_ms": NOW, "list": w.founding.id(), "cases": cases, "signed": signed,
        "bytes": bytes});
    fs::write(VECTORS, serde_json::to_string_pretty(&file).unwrap() + "\n").unwrap();
}
