// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a review of the first program found: thieves, prepared sticks, damage at the wrong moment.

use std::{
    fmt::Display,
    fs,
    path::{Path, PathBuf},
};

use neforgeso_service::{Became, Library, Notice};
use serde_json::Value;

mod common;
use common::*;

fn v0(place: &Path) -> PathBuf {
    place.join("neforgeso/v0")
}

fn under(folder: &str, place: &Path, id: impl Display) -> PathBuf {
    let hex = id.to_string().trim_start_matches("sha256:").to_owned();
    v0(place).join(folder).join("sha256").join(&hex[..2]).join(hex)
}

fn list_file(place: &Path, list: impl Display, name: &str) -> PathBuf {
    v0(place).join("lists").join(list.to_string().trim_start_matches("sha256:")).join(name)
}

fn json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn state_id(place: &Path, list: impl Display) -> String {
    json(&list_file(place, list, "state")).as_str().unwrap().to_owned()
}

/// The index of a state.
fn index(place: &Path, state: &str) -> PathBuf {
    under("bytes", place, json(&under("signed", place, state))["event"]["index"].as_str().unwrap())
}

fn titles(library: &Library) -> Vec<String> {
    let mut titles: Vec<_> = library.list().unwrap().0[0].entries.iter().map(|entry| entry.title.clone()).collect();
    titles.sort();
    titles
}

/// Somebody who has a stick with the catalogue and its recovery code, and signs a state of their own.
fn thief(place: &Place, name: &str, stick: &Path, code: &str) -> Library {
    let thief = place.library(name);
    let list = follow_new(&thief, stick).list;
    thief.commit(thief.change_key(Some(list), code, true, None).unwrap()).unwrap();
    place.add(&thief, &format!("Evil of {name}"));
    thief.publish().unwrap();
    only(thief.copy(stick).unwrap());
    thief
}

/// Lets everything this library remembers of a change of key have happened that many days earlier.
fn days_pass(library: &Path, days: u64) {
    let path = library.join("known.json");
    let mut known = json(&path);
    for list in known.as_object_mut().unwrap().values_mut() {
        for change in list["changes"].as_object_mut().unwrap().values_mut() {
            change["since"] = (change["since"].as_u64().unwrap() - days * 86_400_000).into();
        }
    }
    fs::write(path, serde_json::to_vec(&known).unwrap()).unwrap();
}

#[test]
fn the_keeper_beats_a_thief_with_the_recovery_code() {
    let place = Place::new();
    let (keeper, code) = place.kept("keeper", &["Faust"]);
    let stick = place.dir("stick");
    keeper.copy(&stick).unwrap();
    // The thief knows only the first state.
    place.add(&keeper, "Emma");
    keeper.publish().unwrap();
    thief(&place, "thief", &stick, &code);
    let school = place.library("school");
    follow_new(&school, &stick);
    // The keeper falls for it as well, but is told, and cannot publish.
    let report = follow(&keeper, &stick);
    assert!(report.taken_back);
    assert!(report.notes.iter().any(|note| note.contains("KEY OF YOUR CATALOGUE")), "{:?}", report.notes);
    assert!(report.notes.iter().any(|note| note.contains("Emma")), "{:?}", report.notes);
    place.add(&keeper, "Odyssey");
    assert!(keeper.publish().is_err());
    // With both keys the own last state counts again.
    let new = keeper.change_key(None, &code, false, None).unwrap();
    assert!(new.planned);
    keeper.commit(new).unwrap();
    assert_eq!(titles(&keeper), ["Emma", "Faust"]);
    keeper.publish().unwrap();
    assert_eq!(titles(&keeper), ["Emma", "Faust", "Odyssey"]);
    assert_eq!(keeper.check(None).unwrap().0[0].wrong, None);
    only(keeper.copy(&stick).unwrap());
    follow(&school, &stick);
    assert_eq!(titles(&school), ["Emma", "Faust", "Odyssey"]);
    // The thief's change is shown, and holds nothing up.
    for library in [&keeper, &school] {
        let listed = library.list().unwrap().0.remove(0);
        assert!(listed.notices == [Notice::KeyNotFollowed] && !listed.stands_still(), "{:?}", listed.notices);
    }
    assert_eq!(school.check(None).unwrap().0[0].wrong, None);
}

#[test]
fn the_keeper_beats_two_thieves() {
    let place = Place::new();
    let (keeper, code) = place.kept("keeper", &["Faust"]);
    for name in ["one", "two"] {
        let stick = place.dir(&format!("{name}-stick"));
        keeper.copy(&stick).unwrap();
    }
    let sticks = ["one", "two"].map(|name| place.0.join(format!("{name}-stick")));
    thief(&place, "one", &sticks[0], &code);
    thief(&place, "two", &sticks[1], &code);
    follow(&keeper, &sticks[0]);
    assert!(matches!(follow(&keeper, &sticks[1]).became, Became::Refused(_)));
    assert_eq!(keeper.list().unwrap().0[0].notices, [Notice::Keys]);
    // A copy can still be made of what stood before.
    let fresh = place.dir("fresh");
    let report = only(keeper.copy(&fresh).unwrap());
    assert_eq!((report.became, report.works.whole), (Became::Newer(None), 1));
    keeper.commit(keeper.change_key(None, &code, false, None).unwrap()).unwrap();
    place.add(&keeper, "Emma");
    keeper.publish().unwrap();
    assert_eq!(titles(&keeper), ["Emma", "Faust"]);
    for stick in sticks.iter().chain([&fresh]) {
        only(keeper.copy(stick).unwrap());
        assert_eq!(keeper.check(Some(stick)).unwrap().0[0].wrong, None);
    }
}

/// The key itself was stolen, and the keeper has taken over what the thief signed with it.
#[test]
fn a_new_key_can_leave_out_the_last_states() {
    let place = Place::new();
    let (keeper, code) = place.kept("keeper", &["Faust"]);
    copy_all(&place.0.join("keeper"), &place.0.join("thief"));
    copy_all(&place.0.join("keeper-keys"), &place.0.join("thief-keys"));
    let thief = place.library("thief");
    place.add(&thief, "Evil");
    thief.publish().unwrap();
    let stick = place.dir("stick");
    thief.copy(&stick).unwrap();
    follow(&keeper, &stick);
    assert_eq!(titles(&keeper), ["Evil", "Faust"]);
    assert!(keeper.change_key(None, &code, false, Some(7)).is_err());
    keeper.commit(keeper.change_key(None, &code, false, Some(1)).unwrap()).unwrap();
    assert_eq!(titles(&keeper), ["Faust"]);
    keeper.publish().unwrap();
    assert_eq!(keeper.check(None).unwrap().0[0].wrong, None);
    let report = only(keeper.copy(&stick).unwrap());
    assert!(report.taken_back && report.notes.iter().any(|note| note.contains("Evil")), "{report:?}");
}

/// The first pair of keys, found long after it was replaced.
#[test]
fn an_old_pair_of_keys_comes_too_late() {
    let place = Place::new();
    let (keeper, code) = place.kept("keeper", &["Faust"]);
    copy_all(&place.0.join("keeper"), &place.0.join("found"));
    copy_all(&place.0.join("keeper-keys"), &place.0.join("found-keys"));
    let stick = place.dir("stick");
    keeper.copy(&stick).unwrap();
    // The keeper lost the device: an emergency, which a planned change would beat.
    let rescue = thief(&place, "rescue", &stick, &code);
    let (early, late) = (place.library("early"), place.library("late"));
    follow_new(&early, &stick);
    follow_new(&late, &stick);
    // For `late`, the change lies 91 days before the state on the stick.
    days_pass(&place.0.join("late"), 91);
    follow(&late, &stick);

    let found = place.library("found");
    let evil = place.dir("evil");
    found.commit(found.change_key(None, &code, false, None).unwrap()).unwrap();
    place.add(&found, "Takeover");
    found.publish().unwrap();
    found.copy(&evil).unwrap();
    assert_eq!(follow(&early, &evil).became, Became::Newer(Some(1)));
    let report = follow(&late, &evil);
    // The key of a change that does not count is void, so what the list goes on from is looked for before it: nothing newer.
    assert_eq!(report.became, Became::Behind, "{report:?}");
    assert!(!report.taken_back && report.notes.iter().any(|note| note.contains("90 days")), "{report:?}");
    assert_eq!(titles(&late), ["Evil of rescue", "Faust"]);
    assert_eq!(late.list().unwrap().0[0].notices, [Notice::KeyNotFollowed]);
    assert_eq!(late.check(None).unwrap().0[0].wrong, None);
    drop(rescue);
}

#[test]
fn a_flipped_bit_and_an_old_stick_do_not_take_the_keeper_back() {
    let place = Place::new();
    let (keeper, _) = place.kept("keeper", &["Faust"]);
    let (old, new) = (place.dir("old"), place.dir("new"));
    let list = only(keeper.copy(&old).unwrap()).list;
    place.add(&keeper, "Emma");
    keeper.publish().unwrap();
    keeper.copy(&new).unwrap();
    let home = place.0.join("keeper");
    let two = state_id(&home, list);
    let path = under("signed", &home, &two);
    let good = fs::read(&path).unwrap();
    let mut invalid = json(&path);
    let signature =
        invalid.as_object().unwrap().iter().find(|(_, value)| value.as_str().is_some_and(|s| s.len() > 1000));
    let (name, value) = signature.map(|(name, value)| (name.clone(), value.as_str().unwrap().to_owned())).unwrap();
    let other = if value.starts_with('A') { "B" } else { "A" };
    invalid[&name] = format!("{other}{}", &value[1..]).into();
    place.add(&keeper, "Odyssey");
    // Readable, but not signed by the key; and not readable at all.
    for damaged in [serde_json::to_vec(&invalid).unwrap(), good[..good.len() / 2].to_vec()] {
        fs::write(&path, damaged).unwrap();
        let report = follow(&keeper, &old);
        assert!(matches!(report.became, Became::Refused(_)) && !report.taken_back, "{report:?}");
        assert_eq!(state_id(&home, list), two);
        assert!(keeper.publish().is_err(), "not on damaged ground");
        assert_eq!(follow(&keeper, &new).became, Became::Same);
        assert_eq!(fs::read(&path).unwrap(), good);
    }
    assert_eq!(keeper.publish().unwrap(), (3, 3));
}

/// Nor does a pointer that was set back, or is gone.
#[test]
fn a_second_state_with_the_same_number_is_not_signed() {
    let place = Place::new();
    let (keeper, _) = place.kept("keeper", &["Faust"]);
    let home = place.0.join("keeper");
    let list = keeper.list().unwrap().0[0].list;
    let one = fs::read(list_file(&home, list, "state")).unwrap();
    place.add(&keeper, "Emma");
    keeper.publish().unwrap();
    place.add(&keeper, "Odyssey");
    fs::write(list_file(&home, list, "state"), one).unwrap();
    assert!(keeper.publish().is_err());
    fs::remove_file(list_file(&home, list, "state")).unwrap();
    assert!(keeper.publish().is_err());
}

/// The stick was pulled out after `keys` was written and before `state`.
#[test]
fn a_copy_interrupted_at_a_change_of_key_harms_nobody() {
    let place = Place::new();
    let (keeper, code) = place.kept("keeper", &["Faust"]);
    let stick = place.dir("stick");
    let list = only(keeper.copy(&stick).unwrap()).list;
    let school = place.library("school");
    follow_new(&school, &stick);
    let before = fs::read(list_file(&stick, list, "state")).unwrap();
    place.add(&keeper, "Emma");
    keeper.publish().unwrap();
    keeper.commit(keeper.change_key(None, &code, false, None).unwrap()).unwrap();
    keeper.copy(&stick).unwrap();
    fs::write(list_file(&stick, list, "state"), before).unwrap();
    assert_eq!(follow(&school, &stick).became, Became::Same);
    assert_eq!(school.check(None).unwrap().0[0].wrong, None);
    assert_eq!(only(school.copy(&place.dir("fresh")).unwrap()).became, Became::Newer(None));
}

#[test]
fn damage_to_the_names_of_the_changes_is_healed() {
    let place = Place::new();
    let (keeper, code) = place.kept("keeper", &["Faust"]);
    keeper.commit(keeper.change_key(None, &code, false, None).unwrap()).unwrap();
    keeper.publish().unwrap();
    let (stick, home) = (place.dir("stick"), place.0.join("keeper"));
    let list = only(keeper.copy(&stick).unwrap()).list;
    let good = fs::read(list_file(&stick, list, "keys")).unwrap();
    let mut other_digit = good.clone();
    other_digit[20] = if good[20] == b'0' { b'1' } else { b'0' };
    for damaged in [Some(other_digit), Some(b"[".to_vec()), None] {
        for folder in [&stick, &home] {
            let path = list_file(folder, list, "keys");
            match &damaged {
                Some(bytes) => fs::write(path, bytes).unwrap(),
                None => fs::remove_file(path).unwrap(),
            }
        }
        assert!(keeper.check(None).unwrap().0[0].wrong.is_some() || damaged.is_none());
        assert_eq!(only(keeper.copy(&stick).unwrap()).became, Became::Same);
        assert_eq!(fs::read(list_file(&stick, list, "keys")).unwrap(), good);
        // The library remembers its own changes: it goes on with the new key, never with the old one.
        place.add(&keeper, &format!("Work {damaged:?}").replace(|c: char| !c.is_alphanumeric(), ""));
        keeper.publish().unwrap();
        assert_eq!(fs::read(list_file(&home, list, "keys")).unwrap(), good);
        assert_eq!(keeper.check(None).unwrap().0[0].wrong, None);
        only(keeper.copy(&stick).unwrap());
    }
}

#[test]
fn only_one_catalogue_is_kept_in_a_library() {
    let place = Place::new();
    let (other, code) = place.kept("other", &["Faust"]);
    let stick = place.dir("stick");
    let list = only(other.copy(&stick).unwrap()).list;
    let (mine, _) = place.kept("mine", &["Emma"]);
    mine.follow(&stick, Some(list)).unwrap();
    assert!(mine.change_key(Some(list), &code, true, None).is_err());
}

#[test]
fn a_newer_stick_is_not_set_back_because_it_is_damaged() {
    let place = Place::new();
    let (keeper, _) = place.kept("keeper", &["Faust"]);
    let stick = place.dir("stick");
    let list = only(keeper.copy(&stick).unwrap()).list;
    let late = place.library("late");
    follow_new(&late, &stick);
    place.add(&keeper, "Emma");
    keeper.publish().unwrap();
    keeper.copy(&stick).unwrap();
    let two = state_id(&stick, list);
    flip(&index(&stick, &two));
    assert_eq!(only(late.copy(&stick).unwrap()).became, Became::Behind);
    assert_eq!(state_id(&stick, list), two);
    // Whoever has the newer state mends it.
    assert_eq!(only(keeper.copy(&stick).unwrap()).became, Became::Same);
    assert_eq!(keeper.check(Some(&stick)).unwrap().0[0].wrong, None);
}

#[test]
fn works_are_mended_while_a_contradiction_is_open() {
    let place = Place::new();
    let (keeper, _) = place.kept("keeper", &["Faust"]);
    copy_all(&place.0.join("keeper"), &place.0.join("backup"));
    copy_all(&place.0.join("keeper-keys"), &place.0.join("backup-keys"));
    let (one, two) = (place.dir("one"), place.dir("two"));
    place.add(&keeper, "Emma");
    keeper.publish().unwrap();
    keeper.copy(&one).unwrap();
    let backup = place.library("backup");
    place.add(&backup, "Odyssey");
    backup.publish().unwrap();
    backup.copy(&two).unwrap();
    let school = place.library("school");
    follow_new(&school, &one);
    follow(&school, &two);
    for file in files(&v0(&place.0.join("school")).join("bytes"), 100_000) {
        flip(&file);
    }
    let report = follow(&school, &one);
    assert!(matches!(report.became, Became::Contradiction { .. }));
    assert_eq!(report.works.repaired.len(), 2);
    assert!(school.check(None).unwrap().0[0].works.lacking.is_empty());
}

/// Whoever goes back to the state a change of key names needs its entries.
#[test]
fn a_check_sees_what_a_change_of_key_needs() {
    let place = Place::new();
    let (keeper, code) = place.kept("keeper", &["Faust"]);
    let home = place.0.join("keeper");
    let list = keeper.list().unwrap().0[0].list;
    let one = state_id(&home, list);
    keeper.commit(keeper.change_key(None, &code, false, None).unwrap()).unwrap();
    place.add(&keeper, "Emma");
    keeper.publish().unwrap();
    let stick = place.dir("stick");
    assert!(only(keeper.copy(&stick).unwrap()).notes.is_empty());
    fs::remove_file(index(&home, &one)).unwrap();
    assert!(keeper.check(None).unwrap().0[0].wrong.is_some());
    assert_eq!(only(keeper.copy(&place.dir("second")).unwrap()).notes.len(), 1);
    follow(&keeper, &stick);
    assert_eq!(keeper.check(None).unwrap().0[0].wrong, None);
}

#[test]
fn a_draft_left_by_a_crash_goes_away() {
    let place = Place::new();
    let (keeper, _) = place.kept("keeper", &["Faust"]);
    place.add(&keeper, "Emma");
    let draft = place.0.join("keeper/draft.json");
    let before = fs::read(&draft).unwrap();
    assert_eq!(keeper.list().unwrap().1.len(), 1);
    keeper.publish().unwrap();
    fs::write(&draft, before).unwrap();
    assert!(keeper.list().unwrap().1.is_empty());
}

#[test]
fn one_damaged_catalogue_does_not_stop_the_others() {
    let place = Place::new();
    // The order goes by the ids, which are random.
    for round in 0..4 {
        let (other, _) = place.kept(&format!("other{round}"), &["Faust"]);
        let stick = place.dir(&format!("stick{round}"));
        other.copy(&stick).unwrap();
        let (mine, _) = place.kept(&format!("mine{round}"), &["Emma"]);
        let own = mine.list().unwrap().0[0].list;
        let (_, unknown) = mine.follow(&stick, None).unwrap();
        mine.follow(&stick, Some(unknown[0].0)).unwrap();
        fs::remove_file(under("signed", &place.0.join(format!("mine{round}")), unknown[0].0)).unwrap();
        let backup = place.dir(&format!("backup{round}"));
        let reports = mine.copy(&backup).unwrap();
        let became = |list| reports.iter().find(|report| report.list == list).unwrap().became.clone();
        assert_eq!(became(own), Became::Newer(None));
        assert!(matches!(became(unknown[0].0), Became::Refused(_)));
        let listed = mine.list().unwrap().0;
        assert!(listed.iter().all(|one| one.wrong.is_none() == (one.list == own)));
    }
}

#[cfg(unix)]
mod prepared_sticks {
    use std::os::unix::fs::{MetadataExt, symlink};

    use super::*;

    /// Links at every place a library has folders: nothing outside is touched.
    #[test]
    fn links_lead_nowhere() {
        let place = Place::new();
        let (keeper, _) = place.kept("keeper", &["Faust"]);
        let good = place.dir("good");
        let list = only(keeper.copy(&good).unwrap()).list;
        let hex = list.to_string().trim_start_matches("sha256:").to_owned();
        let shelf = format!("neforgeso/v0/signed/sha256/{}", &hex[..2]);
        let own = format!("neforgeso/v0/lists/{hex}");
        let linked =
            ["neforgeso", "neforgeso/v0", "neforgeso/v0/lists", "neforgeso/v0/bytes", "neforgeso/v0/signed/sha256"];
        for (number, at) in linked.into_iter().chain([shelf.as_str(), own.as_str()]).enumerate() {
            let (evil, outside) = (place.dir(&format!("evil{number}")), place.dir(&format!("outside{number}")));
            for name in ["state", "keys", "film.partial-1.mov", "state.partial-1"] {
                fs::write(outside.join(name), "mine").unwrap();
            }
            copy_all(&good, &evil);
            fs::remove_dir_all(evil.join(at)).unwrap();
            symlink(&outside, evil.join(at)).unwrap();
            assert!(keeper.copy(&evil).is_err(), "{at}");
            assert!(keeper.check(Some(&evil)).is_err(), "{at}");
            assert_eq!(fs::read_dir(&outside).unwrap().count(), 4, "{at}");
            assert!(fs::read_dir(&outside).unwrap().all(|file| fs::read(file.unwrap().path()).unwrap() == b"mine"));
        }
    }

    /// A link at the place of a file is replaced, not followed; and only the program's own leftovers are removed.
    #[test]
    fn files_that_are_links_are_replaced() {
        let place = Place::new();
        let (keeper, _) = place.kept("keeper", &["Faust"]);
        let stick = place.dir("stick");
        let list = only(keeper.copy(&stick).unwrap()).list;
        let victim = place.file("victim.txt", b"three years of notes");
        for path in [under("signed", &stick, list), list_file(&stick, list, "state"), list_file(&stick, list, "keys")] {
            fs::remove_file(&path).unwrap();
            symlink(&victim, &path).unwrap();
        }
        let bystander = list_file(&stick, list, "notes.partial-draft.txt");
        fs::write(&bystander, "mine").unwrap();
        fs::write(list_file(&stick, list, "state.partial-12ab"), "half").unwrap();
        // What macOS keeps beside a file on a stick, left behind alone.
        let second = [list_file(&stick, list, "._keys.partial-12ab"), v0(&stick).join("bytes/sha256/._incoming-12ab")];
        second.iter().for_each(|path| fs::write(path, "half").unwrap());
        only(keeper.copy(&stick).unwrap());
        assert_eq!(fs::read(&victim).unwrap(), b"three years of notes");
        assert!(bystander.exists() && !list_file(&stick, list, "state.partial-12ab").exists());
        assert!(!second.iter().any(|path| path.exists()));
        assert_eq!(keeper.check(Some(&stick)).unwrap().0[0].wrong, None);
    }

    fn pipe(path: &Path) {
        fs::remove_file(path).unwrap();
        assert!(std::process::Command::new("mkfifo").arg(path).status().unwrap().success());
    }

    /// Whoever opens a pipe waits for ever. If this test hangs, something does.
    #[test]
    fn pipes_are_not_opened() {
        let place = Place::new();
        let (keeper, _) = place.kept("keeper", &["Faust"]);
        let empty = place.file("empty.txt", b"");
        taken(keeper.add(&[empty], &details("Empty")).unwrap());
        keeper.publish().unwrap();
        let stick = place.dir("stick");
        let list = only(keeper.copy(&stick).unwrap()).list;
        let nothing = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        pipe(&under("bytes", &stick, nothing));
        assert_eq!(keeper.check(Some(&stick)).unwrap().0[0].works.lacking.len(), 1);
        assert_eq!(follow_new(&place.library("school"), &stick).works.lacking.len(), 1);
        for path in [under("signed", &stick, list), list_file(&stick, list, "state"), list_file(&stick, list, "keys")] {
            pipe(&path);
            keeper.check(Some(&stick)).unwrap();
        }
        only(keeper.copy(&stick).unwrap());
        let checked = keeper.check(Some(&stick)).unwrap().0.remove(0);
        assert_eq!((checked.wrong, checked.works.whole), (None, 2));
    }

    #[test]
    fn the_folder_for_keys_is_private() {
        let place = Place::new();
        place.kept("keeper", &["Faust"]);
        assert_eq!(fs::metadata(place.0.join("keeper-keys")).unwrap().mode() & 0o777, 0o700);
    }
}

/// A thief's change of key lies on the stick the keeper copies to. What the library remembers of it has to be in it.
#[test]
fn a_prepared_stick_does_not_lock_the_keeper_out() {
    let place = Place::new();
    let (keeper, code) = place.kept("keeper", &["Faust"]);
    let stick = place.dir("stick");
    keeper.copy(&stick).unwrap();
    let evil = place.library("evil");
    let list = follow_new(&evil, &stick).list;
    evil.commit(evil.change_key(Some(list), &code, true, None).unwrap()).unwrap();
    evil.copy(&stick).unwrap();
    only(keeper.copy(&stick).unwrap());
    fs::remove_dir_all(&stick).unwrap();
    assert_eq!(keeper.list().unwrap().0[0].wrong, None);
    keeper.commit(keeper.change_key(None, &code, false, None).unwrap()).unwrap();
    place.add(&keeper, "Emma");
    keeper.publish().unwrap();
    assert_eq!(titles(&keeper), ["Emma", "Faust"]);
}

/// The newer stick has lost its newest entries and a state on the way down.
#[test]
fn a_newer_stick_with_two_faults_is_not_set_back() {
    let place = Place::new();
    let (keeper, _) = place.kept("keeper", &["Faust"]);
    let old = place.dir("old");
    keeper.copy(&old).unwrap();
    let late = place.library("late");
    let list = follow_new(&late, &old).list;
    let stick = place.dir("stick");
    let mut states = Vec::new();
    for work in ["Emma", "Odyssey"] {
        place.add(&keeper, work);
        keeper.publish().unwrap();
        keeper.copy(&stick).unwrap();
        states.push(state_id(&stick, list));
    }
    fs::remove_file(index(&stick, &states[1])).unwrap();
    fs::remove_file(under("signed", &stick, &states[0])).unwrap();
    assert_eq!(only(late.copy(&stick).unwrap()).became, Became::Behind);
    assert_eq!(state_id(&stick, list), states[1]);
}
