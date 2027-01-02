// SPDX-License-Identifier: AGPL-3.0-or-later
//! One device and a stick, with real folders: what the plan for the first node wants to see.

use std::{
    fs,
    path::{Path, PathBuf},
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
    DOMAIN,
    follow::{Head, taken as state_of},
    keys::Keys,
    list::{self, State},
};
use neforgeso_service::{Added, Became, Condition, Details, Library, Notice, Secrets};
use neforgeso_store::Folder;

mod common;
use common::*;

#[test]
fn from_one_device_over_a_stick_to_another() {
    let place = Place::new();
    let (keeper, _) = place.kept("keeper", &["Faust", "Emma"]);
    let stick = place.dir("stick");
    let report = only(keeper.copy(&stick).unwrap());
    assert_eq!((report.became, report.works.whole, report.works.brought), (Became::Newer(None), 2, 2));
    assert_eq!(only(keeper.copy(&stick).unwrap()).became, Became::Same);

    let school = place.library("school");
    assert_eq!(follow_new(&school, &stick).works.whole, 2);
    let (checked, _) = school.check(None).unwrap();
    assert_eq!((checked[0].wrong.as_ref(), checked[0].works.whole), (None, 2));

    // A newer stick goes on, an older one does not go back.
    let old = place.0.join("old-stick");
    copy_all(&stick, &old);
    place.add(&keeper, "Odyssey");
    keeper.publish().unwrap();
    assert_eq!(only(keeper.copy(&stick).unwrap()).became, Became::Newer(Some(1)));
    let report = follow(&school, &stick);
    assert_eq!((report.became, report.works.whole, report.works.brought), (Became::Newer(Some(1)), 3, 1));
    let report = follow(&school, &old);
    assert_eq!((report.became, report.state.unwrap().0), (Became::Behind, 2));
    // Nor does a library that is behind write over a newer stick.
    let late = place.library("late");
    follow_new(&late, &old);
    assert_eq!(only(late.copy(&stick).unwrap()).became, Became::Behind);
    assert_eq!(school.check(Some(&stick)).unwrap().0[0].state.unwrap().0, 2);
}

#[test]
fn a_changed_byte_is_found_and_replaced() {
    let place = Place::new();
    let (keeper, _) = place.kept("keeper", &["Faust", "Emma"]);
    let stick = place.dir("stick");
    keeper.copy(&stick).unwrap();
    let home = place.0.join("keeper/neforgeso/v0");
    flip(&files(&home.join("bytes"), 100_000)[0]);

    let works = keeper.check(None).unwrap().0.remove(0).works;
    assert_eq!((works.whole, works.lacking.len(), works.lacking[0].1), (1, 1, Condition::Damaged));
    // The damaged work does not reach the stick, and the stick heals it.
    let report = only(keeper.copy(&stick).unwrap());
    assert_eq!((report.works.whole, report.works.brought), (2, 0));
    let report = follow(&keeper, &stick);
    assert_eq!((report.became, report.works.repaired.len()), (Became::Same, 1));
    assert!(keeper.check(None).unwrap().0[0].works.lacking.is_empty());

    // The own signed objects are healed from the stick as well: here the signature of the state.
    let stand = files(&home.join("signed"), 0);
    for path in &stand {
        flip(path);
        assert!(keeper.check(None).unwrap().0[0].wrong.is_some(), "{}", path.display());
        assert_eq!(follow(&keeper, &stick).became, Became::Same);
        assert_eq!(keeper.check(None).unwrap().0[0].wrong, None, "{}", path.display());
    }

    // Every single file of the copy, one after another: found by a check, healed by a copy.
    for path in files(&stick, 0) {
        flip(&path);
        // A list whose folder has the id's name is still there; its content is not in order any more.
        let checked = keeper.check(Some(&stick)).unwrap().0.remove(0);
        assert!(checked.wrong.is_some() || !checked.works.lacking.is_empty(), "{}", path.display());
        only(keeper.copy(&stick).unwrap_or_else(|e| panic!("{}: {e:#}", path.display())));
        let checked = keeper.check(Some(&stick)).unwrap().0.remove(0);
        assert_eq!((checked.wrong, checked.works.whole), (None, 2), "{}", path.display());
    }
}

/// The stick is pulled out while it is written: at every point, what is there is the old state or known to be incomplete.
#[test]
fn an_interrupted_copy_can_be_told() {
    let place = Place::new();
    let (keeper, _) = place.kept("keeper", &["Faust"]);
    let stick = place.dir("stick");
    keeper.copy(&stick).unwrap();
    let whole = files(&stick, 0);
    for missing in &whole {
        let broken = place.0.join("broken");
        copy_all(&stick, &broken);
        fs::remove_file(broken.join(missing.strip_prefix(&stick).unwrap())).unwrap();
        let checked = keeper.check(Some(&broken)).unwrap().0.remove(0);
        // Without a change of key, the file that lists them is empty and can be done without.
        let needed = !missing.ends_with("keys");
        assert_eq!(checked.wrong.is_some() || !checked.works.lacking.is_empty(), needed, "{}", missing.display());
        fs::remove_dir_all(&broken).unwrap();
    }
    // Written, but not named yet.
    let half = place.0.join("half");
    copy_all(&stick, &half);
    let state = whole.iter().find(|path| path.ends_with("state")).unwrap().strip_prefix(&stick).unwrap();
    fs::remove_file(half.join(state)).unwrap();
    let school = place.library("school");
    let report = follow_new(&school, &half);
    assert_eq!((report.became, report.state), (Became::Unfinished, None));
}

#[test]
fn a_restored_backup_makes_a_contradiction() {
    let place = Place::new();
    let (keeper, code) = place.kept("keeper", &["Faust"]);
    copy_all(&place.0.join("keeper"), &place.0.join("backup"));
    copy_all(&place.0.join("keeper-keys"), &place.0.join("backup-keys"));
    place.add(&keeper, "Emma");
    keeper.publish().unwrap();
    let (one, two) = (place.dir("one"), place.dir("two"));
    keeper.copy(&one).unwrap();
    let backup = place.library("backup");
    place.add(&backup, "Odyssey");
    backup.publish().unwrap();
    backup.copy(&two).unwrap();

    let school = place.library("school");
    follow_new(&school, &one);
    let report = follow(&school, &two);
    assert!(matches!(report.became, Became::Contradiction { shared: Some(_), .. }), "{:?}", report.became);
    assert!(school.list().unwrap().0[0].stands_still());
    // Nothing new from either side now, also not from the one the school had.
    place.add(&keeper, "Iliad");
    keeper.publish().unwrap();
    keeper.copy(&one).unwrap();
    assert!(matches!(follow(&school, &one).became, Became::Contradiction { .. }));
    assert_eq!(school.list().unwrap().0[0].entries.len(), 2);
    // The keeper sees it as soon as they meet the other stick, and changes the key.
    assert!(matches!(only(keeper.copy(&two).unwrap()).became, Became::Contradiction { .. }));
    place.add(&keeper, "Aeneid");
    assert!(keeper.publish().is_err());
    let new = keeper.change_key(None, &code, false, None).unwrap();
    assert!(new.planned);
    keeper.commit(new).unwrap();
    keeper.publish().unwrap();
    keeper.copy(&one).unwrap();
    let report = follow(&school, &one);
    assert_eq!((report.became, report.works.whole), (Became::Newer(Some(2)), 4));
    assert!(!school.list().unwrap().0[0].stands_still());
    // Whoever had the other branch comes back, too.
    let report = only(keeper.copy(&two).unwrap());
    assert_eq!((report.became, report.taken_back), (Became::Newer(Some(3)), true));
}

/// A backup was restored, and both it and the library signed something. The keeper joins both; readers of either follow.
#[test]
fn a_restored_backup_is_joined() {
    let place = Place::new();
    let (keeper, _) = place.kept("keeper", &["Faust"]);
    copy_all(&place.0.join("keeper"), &place.0.join("backup"));
    copy_all(&place.0.join("keeper-keys"), &place.0.join("backup-keys"));
    let backup = place.library("backup");
    for (library, work) in [(&keeper, "Emma"), (&keeper, "Odyssey"), (&backup, "Hamlet"), (&backup, "Hekabe")] {
        place.add(library, work);
        library.publish().unwrap();
    }
    let (one, two) = (place.dir("one"), place.dir("two"));
    keeper.copy(&one).unwrap();
    backup.copy(&two).unwrap();
    let (school, museum) = (place.library("school"), place.library("museum"));
    follow_new(&school, &one);
    follow_new(&museum, &two);
    assert!(matches!(follow(&school, &two).became, Became::Contradiction { .. }));

    // What only one of them has is marked.
    let titles = |library: &Library, all: bool| {
        let listed = library.list().unwrap().0.remove(0);
        let entries = listed.entries.into_iter().filter(|entry| all || listed.disputed.contains(&entry.work));
        let mut titles: Vec<String> = entries.map(|entry| entry.title).collect();
        titles.sort();
        titles
    };
    assert_eq!(titles(&school, false), ["Emma", "Odyssey"]);
    assert_eq!(titles(&museum, false), [] as [&str; 0]);

    // The school knows both, and its stick tells the keeper, who has seen only the own version.
    assert!(keeper.resolve().is_err(), "nothing to join yet");
    let third = place.dir("third");
    only(school.copy(&third).unwrap());
    assert_eq!(follow(&keeper, &third).became, Became::Same);
    assert!(keeper.list().unwrap().0[0].stands_still());
    assert!(keeper.publish().is_err());
    let signed = keeper.resolve().unwrap();
    assert_eq!((signed.number, signed.works, signed.missing), (4, 5, 0));
    assert!(!keeper.list().unwrap().0[0].stands_still());
    // The works themselves are with whoever had the other version.
    assert_eq!(keeper.check(None).unwrap().0[0].works.lacking.len(), 2);
    assert_eq!(follow(&keeper, &two).works.lacking, []);

    only(keeper.copy(&one).unwrap());
    let report = follow(&school, &one);
    assert_eq!((report.became, report.works.whole), (Became::Newer(Some(3)), 5));
    assert!(report.notes.is_empty() && !report.taken_back, "{:?}", report.notes);
    let report = follow(&museum, &one);
    assert_eq!((report.became, report.works.whole), (Became::Newer(Some(3)), 5));
    for library in [&school, &museum, &keeper] {
        assert_eq!(titles(library, true), ["Emma", "Faust", "Hamlet", "Hekabe", "Odyssey"]);
        assert!(!library.list().unwrap().0[0].stands_still());
        // The old version, seen again, is nothing new.
        assert_eq!(follow(library, &two).became, Became::Behind);
        assert_eq!(library.check(None).unwrap().0[0].wrong, None);
    }
    // Copies of either version are brought up to date, and name no branch any more.
    for stick in [&two, &third, &place.dir("fresh")] {
        assert!(matches!(only(keeper.copy(stick).unwrap()).became, Became::Newer(_)));
        assert_eq!(keeper.check(Some(stick)).unwrap().0[0].wrong, None);
        assert_eq!(follow(&museum, stick).became, Became::Same);
    }
    place.add(&keeper, "Iliad");
    assert_eq!(keeper.publish().unwrap(), (5, 6));
}

/// Both the library and its backup join the same two versions. Neither overtakes the other, until the keeper joins these too.
#[test]
fn two_resolutions_do_not_overtake_each_other() {
    let place = Place::new();
    let (keeper, _) = place.kept("keeper", &["Faust"]);
    copy_all(&place.0.join("keeper"), &place.0.join("backup"));
    copy_all(&place.0.join("keeper-keys"), &place.0.join("backup-keys"));
    let backup = place.library("backup");
    let (one, two) = (place.dir("one"), place.dir("two"));
    for (library, work, stick) in [(&keeper, "Emma", &one), (&backup, "Hamlet", &two)] {
        place.add(library, work);
        library.publish().unwrap();
        library.copy(stick).unwrap();
    }
    assert!(matches!(follow(&keeper, &two).became, Became::Contradiction { .. }));
    assert!(matches!(follow(&backup, &one).became, Became::Contradiction { .. }));
    for (library, stick) in [(&keeper, &one), (&backup, &two)] {
        assert_eq!(library.resolve().unwrap().works, 3);
        library.copy(stick).unwrap();
    }
    let school = place.library("school");
    follow_new(&school, &one);
    // The other side has the higher number now, and all works.
    place.add(&backup, "Iliad");
    backup.publish().unwrap();
    backup.copy(&two).unwrap();
    for _ in 0..2 {
        let report = follow(&school, &two);
        assert!(matches!(report.became, Became::Contradiction { .. }), "{:?}", report.became);
        assert_eq!(report.state.unwrap().0, 3);
    }
    assert!(school.list().unwrap().0[0].stands_still());

    assert!(matches!(follow(&keeper, &two).became, Became::Contradiction { .. }));
    assert_eq!(keeper.resolve().unwrap().number, 5);
    keeper.copy(&one).unwrap();
    for library in [&school, &backup] {
        assert!(matches!(follow(library, &one).became, Became::Newer(_)));
        assert!(!library.list().unwrap().0[0].stands_still());
        assert_eq!(follow(library, &two).became, Became::Behind);
    }
}

/// Signs states as another program might, with the keeper's key, and names the newest on a stick.
struct Foreign {
    key: HybridKeys,
    stick: Folder,
    list: Sha256Hash,
}

impl Foreign {
    fn new(place: &Place, stick: &Path) -> Self {
        let seed = fs::read(&files(&place.0.join("keeper-keys"), 0)[0]).unwrap();
        let stick = Folder::open(stick).unwrap();
        let list = stick.lists().unwrap()[0];
        Foreign { key: HybridKeys::from_seed(DOMAIN, seed.try_into().unwrap()), stick, list }
    }

    fn head(&self) -> Head {
        state_of(&self.stick, &self.stick.state(&self.list).unwrap().unwrap()).unwrap()
    }

    /// The state after `head`, which joins `others`, with the works of both `head` and `with`, but not `without`.
    fn sign(&self, head: &Head, others: &[&Head], with: &Head, without: &str) -> Head {
        let (founding, _, keys) = Keys::read(&self.stick, &self.list, &[], &Default::default()).unwrap();
        let others: Vec<_> = others.iter().map(|other| (other.id, other.state.number)).collect();
        let mut entries = head.entries.clone();
        entries.entries.extend(with.entries.entries.clone());
        entries.entries.retain(|_, entry| entry.title != without);
        let time = head.signed.event().time.wall_ms;
        let published = list::publish(&self.key, &keys, &founding, Some(head), &others, entries, time);
        for bytes in published.parts.parts.iter().chain([&published.parts.index]) {
            self.stick.put_bytes(bytes).unwrap();
        }
        self.stick.put_signed(&published.signed).unwrap();
        self.stick.set_state(&self.list, Some(&published.head.id)).unwrap();
        published.head
    }
}

/// A state that lost a work was refused. It counts all the same: another one in its place is a contradiction, and only one
/// that goes on from it repairs it.
#[test]
fn a_refused_state_is_not_forgotten() {
    let place = Place::new();
    let (keeper, _) = place.kept("keeper", &["Faust", "Emma"]);
    let (one, two) = (place.dir("one"), place.dir("two"));
    keeper.copy(&one).unwrap();
    let school = place.library("school");
    follow_new(&school, &one);
    let foreign = Foreign::new(&place, &one);
    let head = foreign.head();
    foreign.sign(&head, &[], &head, "Emma");
    for _ in 0..2 {
        let report = follow(&school, &one);
        assert!(matches!(report.became, Became::Refused(_)), "{:?}", report.became);
        assert!(school.list().unwrap().0[0].stands_still());
    }

    // The keeper knows nothing of it and signs another state with the same number.
    place.add(&keeper, "Iliad");
    keeper.publish().unwrap();
    keeper.copy(&two).unwrap();
    assert!(matches!(follow(&school, &two).became, Became::Contradiction { .. }));
    assert_eq!(school.list().unwrap().0[0].entries.len(), 2);

    // The keeper learns of it and joins both.
    assert!(matches!(follow(&keeper, &one).became, Became::Contradiction { .. }));
    assert_eq!(keeper.resolve().unwrap().works, 3);
    keeper.copy(&two).unwrap();
    assert_eq!(follow(&school, &two).became, Became::Newer(Some(1)));
    assert!(!school.list().unwrap().0[0].stands_still());
}

/// A faulty state goes on from the keeper's own one: the next one repairs it.
#[test]
fn the_keeper_repairs_a_state_at_fault() {
    for wrong_count in [false, true] {
        let place = Place::new();
        let (keeper, _) = place.kept("keeper", &["Faust", "Emma"]);
        let stick = place.dir("stick");
        keeper.copy(&stick).unwrap();
        let school = place.library("school");
        follow_new(&school, &stick);
        let foreign = Foreign::new(&place, &stick);
        let head = foreign.head();
        if wrong_count {
            // Nobody can read its entries as they are.
            let state = State { number: 2, previous: head.id, count: 9, ..head.state.clone() };
            let time = Clock::new(device_of(foreign.key.verifying())).now(head.signed.event().time.wall_ms);
            let signed = Signed::sign(Event::new(time, 1, None, &state).unwrap(), &foreign.key).unwrap();
            foreign.stick.put_signed(&signed).unwrap();
            foreign.stick.set_state(&foreign.list, Some(&signed.id())).unwrap();
        } else {
            foreign.sign(&head, &[], &head, "Emma");
        }
        for library in [&school, &keeper] {
            assert!(matches!(follow(library, &stick).became, Became::Refused(_)));
            assert_eq!(notices(library), [Notice::Faulty]);
        }
        assert!(keeper.publish().unwrap_err().to_string().contains("breaks a rule"));
        let signed = keeper.resolve().unwrap();
        assert_eq!((signed.number, signed.works, signed.missing), (3, 2, 0));
        keeper.copy(&stick).unwrap();
        assert_eq!(follow(&school, &stick).became, Became::Newer(Some(1)));
        // Whoever comes new passes over the faulty one.
        assert_eq!(follow_new(&place.library("new"), &stick).became, Became::Newer(None));
        assert_eq!((notices(&school), notices(&keeper)), (vec![], vec![]));
    }
}

/// A version whose states are missing here stays in mind, and is not called a contradiction.
#[test]
fn a_version_that_cannot_be_compared() {
    let place = Place::new();
    let (keeper, _) = place.kept("keeper", &["Faust"]);
    copy_all(&place.0.join("keeper"), &place.0.join("backup"));
    copy_all(&place.0.join("keeper-keys"), &place.0.join("backup-keys"));
    let (one, two) = (place.dir("one"), place.dir("two"));
    for (library, work, stick) in [(&keeper, "Emma", &one), (&place.library("backup"), "Hamlet", &two)] {
        place.add(library, work);
        library.publish().unwrap();
        library.copy(stick).unwrap();
    }
    let school = place.library("school");
    follow_new(&school, &one);
    follow(&school, &two);
    assert_eq!(notices(&school), [Notice::Versions]);
    let end = Foreign::new(&place, &two).head().id.hex();
    fs::remove_file(files(&place.0.join("school"), 0).iter().find(|path| path.ends_with(&end)).unwrap()).unwrap();
    assert_eq!(notices(&school), [Notice::Unclear]);
    follow(&school, &two);
    assert_eq!(notices(&school), [Notice::Versions]);
}

/// A resolution with a wrong number, or that lost a work, tells of the branches it was to join, whether a folder has it as its newest state or only
/// names it beside that.
#[test]
fn a_resolution_at_fault_hides_no_branch() {
    for (beside, content) in [(false, false), (true, false), (false, true), (true, true)] {
        let place = Place::new();
        let (keeper, _) = place.kept("keeper", &["Faust"]);
        let (one, two) = (place.dir("one"), place.dir("two"));
        keeper.copy(&one).unwrap();
        keeper.copy(&two).unwrap();
        let school = place.library("school");
        follow_new(&school, &one);
        let foreign = Foreign::new(&place, &one);
        let head = foreign.head();
        let (a, b) = (foreign.sign(&head, &[], &head, ""), {
            let mut with = head.clone();
            let mut entry = with.entries.entries.values().next().unwrap().clone();
            (entry.work, entry.title) = (Sha256Hash::of(b"Hamlet"), "Hamlet".into());
            with.entries.entries.insert(entry.work, entry);
            foreign.sign(&head, &[], &with, "")
        });
        // The number is that of an end that was said to be higher.
        let mut higher = b.clone();
        higher.state.number = 8;
        // Or it has lost a work of one of them.
        let bad = if content { foreign.sign(&a, &[&b], &a, "") } else { foreign.sign(&a, &[&higher], &b, "") };
        assert_eq!(bad.state.number, if content { 3 } else { 9 });
        if beside {
            foreign.stick.set_state(&foreign.list, Some(&a.id)).unwrap();
            foreign.stick.set_branches(&foreign.list, &[bad.id]).unwrap();
        }
        follow(&school, &one);
        assert_eq!(school.list().unwrap().0[0].state.unwrap().0, 1, "{beside} {content}");
        assert!(notices(&school).contains(&Notice::Versions), "{beside} {content}");
        // So neither branch is taken alone afterwards.
        foreign.stick.set_branches(&foreign.list, &[]).unwrap();
        foreign.stick.set_state(&foreign.list, Some(&b.id)).unwrap();
        assert!(matches!(follow(&school, &one).became, Became::Contradiction { .. }), "{beside} {content}");
    }
}

/// Whoever sees a state that joins two branches badly knows of the other branch from then on.
#[test]
fn a_bad_resolution_tells_of_the_other_branch() {
    let place = Place::new();
    let (keeper, _) = place.kept("keeper", &["Faust"]);
    let (one, two) = (place.dir("one"), place.dir("two"));
    keeper.copy(&one).unwrap();
    let museum = place.library("museum");
    follow_new(&museum, &one);
    let foreign = Foreign::new(&place, &one);
    let head = foreign.head();
    copy_all(&place.0.join("keeper"), &place.0.join("backup"));
    copy_all(&place.0.join("keeper-keys"), &place.0.join("backup-keys"));
    let backup = place.library("backup");
    for (library, work, stick) in [(&keeper, "Emma", &one), (&backup, "Hamlet", &two)] {
        place.add(library, work);
        library.publish().unwrap();
        library.copy(stick).unwrap();
    }
    let school = place.library("school");
    follow_new(&school, &one);
    let (a, b) = (foreign.head(), Foreign::new(&place, &two).head());
    assert_eq!((a.state.previous, b.state.previous), (head.id, head.id));
    copy_all(&two.join("neforgeso/v0/signed"), &one.join("neforgeso/v0/signed"));
    copy_all(&two.join("neforgeso/v0/bytes"), &one.join("neforgeso/v0/bytes"));
    foreign.sign(&a, &[&b], &b, "Hamlet");

    assert!(matches!(follow(&school, &one).became, Became::Refused(_)));
    let listed = school.list().unwrap().0.remove(0);
    let disputed: Vec<_> = listed.entries.iter().filter(|entry| listed.disputed.contains(&entry.work)).collect();
    assert_eq!((listed.stands_still(), disputed.len()), (true, 1));
    assert_eq!(disputed[0].title, "Emma");

    // Whoever stands before the branches part goes into none of them, and keeps the bad state in mind as well.
    let report = follow(&museum, &one);
    assert!(matches!(report.became, Became::Contradiction { .. }), "{:?}", report.became);
    assert_eq!(report.state.unwrap().0, 1);
    assert!(museum.list().unwrap().0[0].stands_still());
}

/// If an end of the newest state is missing, nobody takes that state. But its other ends are branches, and are kept in mind.
#[test]
fn a_state_nobody_can_judge_tells_of_its_ends() {
    let place = Place::new();
    let (keeper, _) = place.kept("keeper", &["Faust"]);
    let one = place.dir("one");
    keeper.copy(&one).unwrap();
    let school = place.library("school");
    follow_new(&school, &one);
    let foreign = Foreign::new(&place, &one);
    let head = foreign.head();
    let version = |title: &str| {
        let mut with = head.clone();
        let mut entry = with.entries.entries.values().next().unwrap().clone();
        (entry.work, entry.title) = (Sha256Hash::of(title.as_bytes()), title.into());
        with.entries.entries.insert(entry.work, entry);
        foreign.sign(&head, &[], &with, "")
    };
    let (known, missing, third) = (version("Emma"), version("Hamlet"), version("Werther"));
    let joined = foreign.sign(&known, &[&missing], &missing, "");
    let hex = missing.id.to_string()[7..].to_owned();
    fs::remove_file(one.join("neforgeso/v0/signed/sha256").join(&hex[..2]).join(&hex)).unwrap();
    assert_eq!(foreign.head().id, joined.id);
    follow(&school, &one);
    assert_eq!(school.list().unwrap().0[0].state.unwrap().0, 1);
    // So a third branch is not taken alone afterwards.
    foreign.stick.set_state(&foreign.list, Some(&third.id)).unwrap();
    let report = follow(&school, &one);
    assert!(matches!(report.became, Became::Contradiction { .. }), "{:?}", report.became);
    assert_eq!(report.state.unwrap().0, 1);
}

/// Whoever still stands before the two versions takes neither of them from a stick that names both.
#[test]
fn a_stick_that_names_both_versions() {
    let place = Place::new();
    let (keeper, _) = place.kept("keeper", &["Faust"]);
    let first = place.dir("first");
    keeper.copy(&first).unwrap();
    let school = place.library("school");
    follow_new(&school, &first);
    copy_all(&place.0.join("keeper"), &place.0.join("backup"));
    copy_all(&place.0.join("keeper-keys"), &place.0.join("backup-keys"));
    let backup = place.library("backup");
    for (library, work) in [(&keeper, "Emma"), (&backup, "Hamlet")] {
        place.add(library, work);
        library.publish().unwrap();
    }
    let (one, two) = (place.dir("one"), place.dir("two"));
    keeper.copy(&one).unwrap();
    // The backup meets the keeper's copy: it leaves the state there as it is and names its own beside it.
    assert!(matches!(only(backup.copy(&one).unwrap()).became, Became::Contradiction { .. }));
    let report = follow(&school, &one);
    assert!(matches!(report.became, Became::Contradiction { .. }), "{report:?}");
    assert_eq!(report.state.unwrap().0, 1);
    // Whoever has nothing yet takes the one and knows of the other.
    let new = place.library("new");
    follow_new(&new, &one);
    assert!(new.list().unwrap().0[0].stands_still());
    // The list of branches is only a hint: rubbish in it harms nobody.
    backup.copy(&two).unwrap();
    for path in files(&one, 0).iter().filter(|path| path.ends_with("branches")) {
        for rubbish in ["[]", "{", r#"["sha256:0000000000000000000000000000000000000000000000000000000000000000"]"#] {
            fs::write(path, rubbish).unwrap();
            assert!(new.list().unwrap().0[0].stands_still());
            follow(&new, &one);
        }
    }
    // Nor does it make anybody forget what was heard before.
    assert!(matches!(follow(&school, &one).became, Became::Contradiction { .. }));
    assert_eq!(school.list().unwrap().0[0].state.unwrap().0, 1);
}

/// Branches that part later: everybody who stands before them goes on to what they share, whichever is met first.
#[test]
fn what_all_branches_share_is_taken() {
    let place = Place::new();
    let (keeper, _) = place.kept("keeper", &["Faust"]);
    let first = place.dir("first");
    keeper.copy(&first).unwrap();
    for late in ["late", "last"] {
        copy_all(&place.0.join("keeper"), &place.0.join(late));
        copy_all(&place.0.join("keeper-keys"), &place.0.join(format!("{late}-keys")));
    }
    place.add(&keeper, "Emma");
    keeper.publish().unwrap();
    copy_all(&place.0.join("keeper"), &place.0.join("backup"));
    copy_all(&place.0.join("keeper-keys"), &place.0.join("backup-keys"));
    let backup = place.library("backup");
    let (one, two) = (place.dir("one"), place.dir("two"));
    for (library, work, stick) in [(&keeper, "Iliad", &one), (&backup, "Hamlet", &two)] {
        place.add(library, work);
        library.publish().unwrap();
        library.copy(stick).unwrap();
    }
    // Two who took one of the branches each, and then heard of the other.
    let mut both = Vec::new();
    for (name, here, there) in [("museum", &one, &two), ("archive", &two, &one)] {
        let library = place.library(name);
        follow_new(&library, here);
        assert!(matches!(follow(&library, there).became, Became::Contradiction { .. }));
        let stick = place.dir(&format!("{name}-stick"));
        library.copy(&stick).unwrap();
        both.push(stick);
    }
    let school = place.library("school");
    follow_new(&school, &first);
    for (library, stick) in [(&school, &both[0]), (&place.library("late"), &both[1])] {
        let report = follow(library, stick);
        assert_eq!((report.became, report.state.unwrap().0), (Became::Newer(Some(1)), 2), "{:?}", report.notes);
        assert_eq!(report.notes.len(), 1, "{:?}", report.notes);
        // Neither branch is taken alone afterwards, in whatever order they come.
        for stick in [&one, &two, &both[1], &one] {
            let report = follow(library, stick);
            assert!(matches!(report.became, Became::Contradiction { .. }), "{:?}", report.became);
            assert_eq!(report.state.unwrap().0, 2);
        }
        let listed = library.list().unwrap().0.remove(0);
        assert!(listed.stands_still() && listed.disputed.is_empty());
    }
    // A copy of it names both, so whoever takes it learns of them.
    let third = place.dir("third");
    school.copy(&third).unwrap();
    let new = place.library("new");
    assert_eq!(follow_new(&new, &third).state.unwrap().0, 2);
    assert!(new.list().unwrap().0[0].stands_still());

    // A keeper whose library stands where they part joins both.
    let late = place.library("late");
    assert!(late.publish().is_err());
    let signed = late.resolve().unwrap();
    assert_eq!((signed.number, signed.works, signed.missing), (4, 4, 0));
    let joined = place.dir("joined");
    late.copy(&joined).unwrap();
    for library in [&school, &new, &keeper, &backup, &place.library("museum"), &place.library("last")] {
        let report = follow(library, &joined);
        assert!(matches!(report.became, Became::Newer(_)), "{:?}", report.became);
        assert!(!library.list().unwrap().0[0].stands_still());
    }
}

fn notices(library: &Library) -> Vec<Notice> {
    library.list().unwrap().0.remove(0).notices
}

fn local(place: &Place, library: &str, file: &str) -> serde_json::Value {
    serde_json::from_slice(&fs::read(place.0.join(library).join(file)).unwrap()).unwrap()
}

/// The ends a library has in mind: those of contradictions, and those joined without their entries.
fn in_mind(place: &Place, library: &str) -> (usize, usize) {
    let known = local(place, library, "known.json");
    let unchecked = known.as_object().unwrap().values().next().unwrap()["unchecked"].as_array().map_or(0, Vec::len);
    (local(place, library, "contradictions.json").as_array().unwrap().len(), unchecked)
}

/// Nobody had the entries of a branch when it was joined. They turn up later, with a work the state does not have.
#[test]
fn entries_that_turn_up_late_are_compared() {
    let place = Place::new();
    let (keeper, _) = place.kept("keeper", &["Faust"]);
    let (whole, bare, stick) = (place.dir("whole"), place.dir("bare"), place.dir("stick"));
    keeper.copy(&whole).unwrap();
    let foreign = Foreign::new(&place, &whole);
    let first = foreign.head();
    let mut with = first.clone();
    let mut entry = with.entries.entries.values().next().unwrap().clone();
    (entry.work, entry.title) = (Sha256Hash::of(b"Hamlet"), "Hamlet".into());
    with.entries.entries.insert(entry.work, entry);
    let other = foreign.sign(&first, &[], &with, "");
    copy_all(&whole, &bare);
    let index = other.state.index.hex();
    fs::remove_file(files(&bare, 0).iter().find(|path| path.ends_with(&index)).unwrap()).unwrap();

    place.add(&keeper, "Emma");
    keeper.publish().unwrap();
    keeper.copy(&stick).unwrap();
    let school = place.library("school");
    follow_new(&school, &stick);
    for library in [&keeper, &school] {
        assert!(matches!(follow(library, &bare).became, Became::Contradiction { .. }));
    }
    let signed = keeper.resolve().unwrap();
    assert_eq!((signed.number, signed.works, signed.missing), (3, 2, 1));
    keeper.copy(&stick).unwrap();
    let report = follow(&school, &stick);
    assert_eq!((report.became, report.notes.len()), (Became::Newer(Some(2)), 1));
    for (name, library) in [("keeper", &keeper), ("school", &school)] {
        assert_eq!(in_mind(&place, name), (0, 1), "{name}");
        assert_eq!(notices(library), [Notice::Unchecked]);
        assert!(!library.list().unwrap().0[0].stands_still());
        assert_eq!(follow(library, &stick).became, Became::Same);
    }

    // Now they are there. The list stands still for the reader until a state has the work.
    let report = follow(&school, &whole);
    assert!(matches!(report.became, Became::Contradiction { .. }), "{:?}", report.became);
    let listed = school.list().unwrap().0.remove(0);
    assert!(listed.stands_still() && listed.disputed.is_empty());
    assert_eq!(notices(&school), [Notice::Lacking]);
    place.add(&keeper, "Iliad");
    keeper.publish().unwrap();
    keeper.copy(&stick).unwrap();
    assert!(matches!(follow(&school, &stick).became, Became::Contradiction { .. }));
    assert_eq!(school.list().unwrap().0[0].state.unwrap().0, 3);

    // The keeper sees it as well, and the next state has the work. It joins nothing a second time.
    assert!(matches!(follow(&keeper, &whole).became, Became::Contradiction { .. }));
    assert_eq!(keeper.publish().unwrap(), (5, 4));
    keeper.copy(&stick).unwrap();
    assert_eq!(follow(&school, &stick).became, Became::Newer(Some(3)));
    for (name, library) in [("keeper", &keeper), ("school", &school)] {
        assert!(!library.list().unwrap().0[0].stands_still());
        assert_eq!(in_mind(&place, name), (0, 0), "{name}");
    }
}

/// A reader keeps 100 ends in mind. Open ones come before those without entries, and the 101st is not kept.
#[test]
fn a_hundred_branches_are_kept_in_mind() {
    let place = Place::new();
    let (keeper, _) = place.kept("keeper", &["Faust"]);
    let (many, more) = (place.dir("many"), place.dir("more"));
    keeper.copy(&many).unwrap();
    let foreign = Foreign::new(&place, &many);
    let first = foreign.head();
    let branch = |name: &str| {
        let mut with = first.clone();
        let mut entry = with.entries.entries.values().next().unwrap().clone();
        (entry.work, entry.title) = (Sha256Hash::of(name.as_bytes()), name.into());
        with.entries.entries.insert(entry.work, entry);
        foreign.sign(&first, &[], &with, "")
    };
    let lost = branch("lost");
    let bare = place.0.join("bare");
    copy_all(&many, &bare);
    for folder in [&bare, &many] {
        let index = lost.state.index.hex();
        fs::remove_file(files(folder, 0).iter().find(|path| path.ends_with(&index)).unwrap()).unwrap();
    }
    place.add(&keeper, "Emma");
    keeper.publish().unwrap();
    assert!(matches!(follow(&keeper, &bare).became, Became::Contradiction { .. }));
    keeper.resolve().unwrap();
    assert_eq!(in_mind(&place, "keeper"), (0, 1));

    let ends: Vec<Sha256Hash> = (0..100).map(|n| branch(&n.to_string()).id).collect();
    foreign.stick.set_branches(&foreign.list, &ends).unwrap();
    assert!(matches!(follow(&keeper, &many).became, Became::Contradiction { .. }));
    assert_eq!(in_mind(&place, "keeper"), (100, 0));
    copy_all(&many, &more);
    let one_more = Foreign::new(&place, &more);
    one_more.sign(&first, &[], &branch("one more"), "");
    one_more.stick.set_branches(&one_more.list, &[]).unwrap();
    assert!(matches!(follow(&keeper, &more).became, Became::Contradiction { .. }));
    assert_eq!(in_mind(&place, "keeper"), (100, 0));

    // With the own branch that is 101, so two states join them.
    let signed = keeper.resolve().unwrap();
    assert_eq!((signed.number, signed.works), (5, 102));
    assert!(!keeper.list().unwrap().0[0].stands_still());
    // Once there is room again, the one that was not kept counts as soon as somebody names it.
    assert!(matches!(follow(&keeper, &more).became, Became::Contradiction { .. }));
    assert_eq!(in_mind(&place, "keeper").0, 1);
}

/// The end of a branch that was joined long ago is lost everywhere. Whoever took a thief's state comes back all the same.
#[test]
fn a_lost_branch_does_not_stop_a_rescue() {
    let place = Place::new();
    let (keeper, code) = place.kept("keeper", &["Faust"]);
    copy_all(&place.0.join("keeper"), &place.0.join("backup"));
    copy_all(&place.0.join("keeper-keys"), &place.0.join("backup-keys"));
    let backup = place.library("backup");
    let (one, two) = (place.dir("one"), place.dir("two"));
    for (library, work, stick) in [(&keeper, "Emma", &one), (&backup, "Hamlet", &two)] {
        place.add(library, work);
        library.publish().unwrap();
        library.copy(stick).unwrap();
    }
    let lost = Foreign::new(&place, &two).head().id;
    follow(&keeper, &two);
    assert_eq!(keeper.resolve().unwrap().number, 3);
    let school = place.library("school");
    keeper.copy(&one).unwrap();
    follow_new(&school, &one);
    let thief = Foreign::new(&place, &one);
    let head = thief.head();
    thief.sign(&head, &[], &head, "");
    assert_eq!(follow(&school, &one).state.unwrap().0, 4);

    keeper.commit(keeper.change_key(None, &code, false, None).unwrap()).unwrap();
    place.add(&keeper, "Iliad");
    keeper.publish().unwrap();
    let new = place.dir("new");
    keeper.copy(&new).unwrap();
    let name = lost.to_string().split_off("sha256:".len());
    for folder in [&new, &place.0.join("school")] {
        let mut found = files(folder, 0);
        found.retain(|file| file.ends_with(&name));
        assert_eq!(found.len(), 1);
        fs::remove_file(&found[0]).unwrap();
    }
    let report = follow(&school, &new);
    assert!(report.taken_back, "{:?} {:?} {:?}", report.became, report.state, report.notes);
    assert_eq!((report.became, report.works.whole), (Became::Newer(Some(3)), 3));
    assert!(report.notes.iter().any(|note| note.contains("joined before")), "{:?}", report.notes);
    assert_eq!(follow(&school, &new).became, Became::Same);

    assert_eq!(in_mind(&place, "school"), (0, 1), "the lost end is not kept in mind");

    // It hands the rescue on. Whoever comes new needs the end, and goes on once it is there.
    let third = place.dir("third");
    let report = only(school.copy(&third).unwrap());
    assert_eq!(
        (report.became, report.state.map(|state| state.0)),
        (Became::Newer(None), Some(4)),
        "{:?}",
        report.notes
    );
    let museum = place.library("museum");
    assert!(matches!(follow_new(&museum, &third).became, Became::Refused(_)));
    assert_eq!(follow_new(&museum, &two).state.unwrap().0, 2);
    // The rescued library can be told of it, too, and its next copy is whole.
    assert_eq!(follow(&school, &two).became, Became::Behind);
    assert_eq!(in_mind(&place, "school"), (0, 0), "it was compared, and the work is there");
    let whole = place.dir("whole");
    assert_eq!(only(school.copy(&whole).unwrap()).notes, [] as [&str; 0]);
    assert_eq!(follow_new(&place.library("late"), &whole).state.unwrap().0, 4);
    assert_eq!(follow(&museum, &third).state.unwrap().0, 4);
}

#[test]
fn a_new_key_goes_on_with_the_same_catalogue() {
    let place = Place::new();
    let (keeper, code) = place.kept("keeper", &["Faust"]);
    let stick = place.dir("stick");
    keeper.copy(&stick).unwrap();
    let school = place.library("school");
    let list = follow_new(&school, &stick).list;

    assert!(keeper.change_key(None, "not a code", false, None).is_err());
    let other = place.library("other").init("Other").unwrap().code.to_string();
    assert!(keeper.change_key(None, &other, false, None).is_err());
    let new = keeper.change_key(None, &code, false, None).unwrap();
    let second = new.code.to_string();
    keeper.commit(new).unwrap();
    assert!(keeper.change_key(None, &code, false, None).is_err(), "the old code is used up");
    place.add(&keeper, "Emma");
    keeper.publish().unwrap();
    keeper.copy(&stick).unwrap();
    let report = follow(&school, &stick);
    assert_eq!((report.list, report.became), (list, Became::Newer(Some(1))));

    // The device is gone; a stick and the code are left.
    drop(keeper);
    let rescue = place.library("rescue");
    follow_new(&rescue, &stick);
    assert!(rescue.change_key(Some(list), &second, false, None).is_err());
    let new = rescue.change_key(Some(list), &second, true, None).unwrap();
    assert!(!new.planned);
    rescue.commit(new).unwrap();
    place.add(&rescue, "Odyssey");
    rescue.publish().unwrap();
    rescue.copy(&stick).unwrap();
    let report = follow(&school, &stick);
    assert_eq!((report.became, report.works.whole), (Became::Newer(Some(2)), 3));
}

#[test]
fn what_is_added() {
    let place = Place::new();
    let library = place.library("library");
    let book = place.file("a.txt", b"text");
    let add = |file: &Path, details: &Details| library.add(&[file.to_owned()], details);
    assert!(add(&book, &details("A")).is_err(), "no catalogue yet");
    library.commit(library.init("Test").unwrap()).unwrap();
    assert!(library.init("Second").is_err());
    assert!(library.publish().is_err(), "nothing to publish");
    assert!(library.copy(&place.dir("stick")).is_err(), "nothing to copy");
    assert!(!place.0.join("stick/neforgeso").exists());

    for (name, content) in [
        ("a.epub", b"no zip".as_slice()),
        ("a.pdf", b"text".as_slice()),
        ("a.jpg", b"\xff\xd8\xff"),
        ("a.bin", b"a\0b"),
    ] {
        assert!(add(&place.file(name, content), &details("A")).is_err(), "{name}");
    }
    let wrong = |change: fn(&mut Details)| {
        let mut details = details("A");
        change(&mut details);
        add(&book, &details).is_err()
    };
    assert!(wrong(|d| d.title = " ".into()));
    assert!(wrong(|d| d.rights = "all mine".into()));
    assert!(wrong(|d| d.place = "Portugal".into()));
    assert!(wrong(|d| d.stage = Some("good".into())));

    let work = taken(add(&book, &details("A")).unwrap());
    library.publish().unwrap();
    assert!(library.publish().is_err(), "nothing new");
    // The same again corrects it, and what is known for another country stays beside it.
    let corrected = Details { rights: "CC-BY-4.0".into(), place: "PT".into(), ..details("A, corrected") };
    assert_eq!(taken(add(&book, &corrected).unwrap()).id, work.id);
    assert_eq!(library.publish().unwrap(), (2, 1));
    let entry = library.list().unwrap().0.remove(0).entries.remove(0);
    assert_eq!((entry.title.as_str(), entry.changed), ("A, corrected", 1));
    let since: Vec<_> = entry.rights.iter().map(|r| (r.place.as_str(), r.status.as_str(), r.since)).collect();
    assert_eq!(since, [("*", "public-domain", Some(1)), ("PT", "licence", Some(2))]);
}

#[test]
fn books_keep_the_profile() {
    let place = Place::new();
    let library = place.library("library");
    library.commit(library.init("Test").unwrap()).unwrap();
    let (good, bad) = (place.file("good.epub", &epub("<img src=\"#\"/>")), place.file("bad.epub", &epub("<script/>")));
    let before = fs::read(&good).unwrap();
    // One bad book keeps out the whole work, and nothing of it is left.
    let Added::Refused(books) = library.add(&[good.clone(), bad], &details("A")).unwrap() else { panic!() };
    assert_eq!(books.len(), 1);
    assert_eq!((books[0].0.as_str(), books[0].1.refused.len()), ("bad.epub", 1));
    assert!(library.list().unwrap().1.is_empty());
    assert_eq!(files(&place.0.join("library/neforgeso/v0/bytes"), 0), Vec::<PathBuf>::new());

    let Added::Taken(_, books) = library.add(std::slice::from_ref(&good), &details("A")).unwrap() else { panic!() };
    assert_eq!(books[0].1.hints.len(), 1, "a picture without a description");
    assert_eq!(library.publish().unwrap(), (1, 1));
    assert_eq!(fs::read(&good).unwrap(), before);

    // Refused by its size alone, before it is read.
    let large = place.file("large.epub", &epub("<img src=\"#\" alt=\"\"/>"));
    fs::OpenOptions::new().write(true).open(&large).unwrap().set_len((256 << 20) + 1).unwrap();
    let Err(why) = library.add(&[large], &details("B")) else { panic!() };
    assert_eq!(why.to_string(), "large.epub has 257 MiB; a book may have 256");
}

#[test]
fn only_one_at_a_time_and_never_onto_itself() {
    let place = Place::new();
    let (library, _) = place.kept("library", &["Faust"]);
    assert!(Library::open(&place.0.join("library"), Secrets::Folder(place.0.clone())).is_err());
    assert!(library.copy(&place.0.join("library")).is_err());
    assert!(library.follow(&place.0.join("library"), None).is_err());
    assert!(library.copy(&place.0.join("not-plugged-in")).is_err());
    assert!(!place.0.join("not-plugged-in").exists());
    assert!(library.follow(&place.dir("empty"), None).is_err());
}

/// A stick with FAT that is pulled out while a folder is made can hold its name as that of an empty file. This was seen on
/// images of such sticks.
#[test]
fn a_copy_is_finished_where_a_folder_was_only_begun() {
    let place = Place::new();
    let (keeper, _) = place.kept("home", &["Faust"]);
    let list = keeper.list().unwrap().0[0].list;
    let stick = place.dir("stick");
    keeper.copy(&stick).unwrap();
    let root = stick.join("neforgeso/v0");
    let bucket = |kind: &str| {
        let buckets = fs::read_dir(root.join(kind).join("sha256")).unwrap();
        buckets.map(|one| one.unwrap().path()).next().unwrap()
    };
    for folder in [bucket("bytes"), bucket("signed"), root.join("lists").join(list.hex()), root.join("signed")] {
        fs::remove_dir_all(&folder).unwrap();
        fs::write(&folder, "").unwrap();
        only(keeper.copy(&stick).unwrap());
        let (checked, _) = keeper.check(Some(&stick)).unwrap();
        assert!(checked[0].wrong.is_none() && checked[0].works.lacking.is_empty(), "{folder:?}: {checked:?}");
        assert_eq!(checked[0].works.whole, 1);
    }
    // What holds something is somebody's file and stays.
    let theirs = bucket("bytes");
    fs::remove_dir_all(&theirs).unwrap();
    fs::write(&theirs, "mine").unwrap();
    let _ = keeper.copy(&stick);
    assert_eq!(fs::read(&theirs).unwrap(), b"mine");
}

/// A change of key names the first state as the last one: readers go along, and nobody needs the states between any more.
#[test]
fn a_long_list_is_shortened() {
    let place = Place::new();
    let (keeper, code) = place.kept("keeper", &["Faust"]);
    let (stick, old) = (place.dir("stick"), place.dir("old"));
    assert!(keeper.shorten(&code).is_err(), "there is only one state");
    let (school, museum) = (place.library("school"), place.library("museum"));
    for (at, title) in ["Emma", "Odyssey", "Iliad", "Aeneid", "Hamlet"].iter().enumerate() {
        place.add(&keeper, title);
        keeper.publish().unwrap();
        if at == 1 {
            keeper.copy(&old).unwrap();
            follow_new(&school, &old);
        }
    }
    keeper.copy(&stick).unwrap();
    follow_new(&museum, &stick);
    assert_eq!(keeper.states().unwrap(), 6);

    place.add(&keeper, "Othello");
    assert!(keeper.shorten("not a code").is_err());
    let new = keeper.shorten(&code).unwrap();
    assert!(new.planned);
    let second = new.code.to_string();
    keeper.commit(new).unwrap();
    assert_eq!(keeper.publish().unwrap(), (2, 7), "the works of the newest state, and the one that waited");
    assert_eq!(keeper.states().unwrap(), 2);
    let fresh = place.dir("fresh");
    for copy in [&stick, &fresh] {
        let report = only(keeper.copy(copy).unwrap());
        assert!(matches!(report.became, Became::Newer(_)), "{:?}", report.became);
    }
    // From the end, from the middle, and new from a stick that never had the states between.
    for (reader, from) in [(&museum, &stick), (&school, &fresh)] {
        let report = follow(reader, from);
        assert_eq!((report.state.unwrap().0, report.works.whole, report.taken_back), (2, 7, true));
        assert_eq!(reader.check(None).unwrap().0[0].works.whole, 7);
        assert!(reader.list().unwrap().0[0].notices.is_empty());
    }
    let late = place.library("late");
    assert_eq!(follow_new(&late, &fresh).works.whole, 7);
    // The stick of before brings nobody back.
    let report = follow(&late, &old);
    assert_eq!((report.became, report.state.unwrap().0), (Became::Behind, 2));

    // Once more, with the second key: it goes on from that one's first state.
    for title in ["Macbeth", "Lear"] {
        place.add(&keeper, title);
        keeper.publish().unwrap();
    }
    keeper.commit(keeper.shorten(&second).unwrap()).unwrap();
    assert_eq!(keeper.publish().unwrap(), (3, 9));
    keeper.copy(&fresh).unwrap();
    for reader in [&museum, &school, &late] {
        let report = follow(reader, &fresh);
        assert_eq!((report.state.unwrap().0, report.works.whole), (3, 9));
    }
}

/// With a long list, any change of key shortens it: no later one could go back behind this one.
#[test]
#[ignore = "signs 1,000 states: run it with --release"]
fn every_change_of_key_shortens_a_long_list() {
    let place = Place::new();
    let (keeper, code) = place.kept("keeper", &["Faust"]);
    place.add(&keeper, "Emma");
    keeper.publish().unwrap();
    let stick = place.dir("stick");
    keeper.copy(&stick).unwrap();
    let school = place.library("school");
    follow_new(&school, &stick);
    let foreign = Foreign::new(&place, &stick);
    let mut head = foreign.head();
    while head.state.number < 1_005 {
        head = foreign.sign(&head, &[], &head, "");
    }
    assert!(matches!(follow(&keeper, &stick).became, Became::Newer(_)));
    // State 1,000 is not long yet, and the keeper may leave out the last ones.
    assert!(!keeper.change_key(None, &code, false, Some(1_000)).unwrap().shortens());
    let new = keeper.change_key(None, &code, false, Some(1_004)).unwrap();
    assert!(new.shortens());
    keeper.commit(new).unwrap();
    assert_eq!(keeper.publish().unwrap(), (2, 2));
    keeper.copy(&stick).unwrap();
    let report = follow(&school, &stick);
    assert_eq!((report.state.unwrap().0, report.works.whole), (2, 2));
}

/// Two branches are too long to be kept both. Whichever a reader heard of first, it goes on with neither.
#[test]
#[ignore = "signs 12,000 states: run it with --release"]
fn a_branch_without_room_still_holds_back() {
    let place = Place::new();
    let (keeper, _) = place.kept("keeper", &["Faust"]);
    copy_all(&place.0.join("keeper"), &place.0.join("backup"));
    copy_all(&place.0.join("keeper-keys"), &place.0.join("backup-keys"));
    let start = place.dir("start");
    keeper.copy(&start).unwrap();
    let readers = [place.library("one"), place.library("two")];
    for reader in &readers {
        follow_new(reader, &start);
    }
    let sticks = [place.dir("left"), place.dir("right")];
    let mut ends = Vec::new();
    for ((library, title), stick) in [(keeper, "Emma"), (place.library("backup"), "Odyssey")].iter().zip(&sticks) {
        place.add(library, title);
        library.publish().unwrap();
        library.copy(stick).unwrap();
        let foreign = Foreign::new(&place, stick);
        let mut head = foreign.head();
        while head.state.number < 6_000 {
            head = foreign.sign(&head, &[], &head, "");
        }
        ends.push(head.id);
    }
    for (at, reader) in readers.iter().enumerate() {
        // A stick with both, which names one as its state and the other as a branch.
        let both = place.0.join(format!("both-{at}"));
        copy_all(&sticks[1 - at], &both);
        copy_all(&sticks[at], &both);
        let folder = Folder::open(&both).unwrap();
        folder.set_branches(&folder.lists().unwrap()[0], &[ends[1 - at]]).unwrap();
        follow(reader, &both);
        assert!(reader.list().unwrap().0[0].stands_still());
        let many = files(&place.0.join(["one", "two"][at]).join("neforgeso/v0/signed"), 0).len();
        assert!(many < 10_010, "{many} signed objects are kept");
    }
    // Each now sees only the one it did not keep, and then only the other.
    for (at, reader) in readers.iter().enumerate() {
        for stick in [&sticks[1 - at], &sticks[at], &start] {
            follow(reader, stick);
            let list = reader.list().unwrap().0.remove(0);
            assert_eq!((list.state.unwrap().0, list.stands_still()), (1, true));
        }
    }
}
