// SPDX-License-Identifier: AGPL-3.0-or-later
//! One device and a stick, with real folders: what the plan for the first node wants to see.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
};

use kernoid_codec::zip::ZipWriter;
use neforgeso_service::{Added, Became, Condition, Details, Library, Report, Secrets, Work};

/// A folder of its own, removed at the end.
struct Place(PathBuf);

impl Place {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!("neforgeso-test-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let place = std::env::temp_dir().join(name);
        fs::create_dir(&place).unwrap();
        Place(place)
    }

    fn dir(&self, name: &str) -> PathBuf {
        let dir = self.0.join(name);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn library(&self, name: &str) -> Library {
        Library::open(&self.0.join(name), Secrets::Folder(self.0.join(format!("{name}-keys")))).unwrap()
    }

    fn file(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.dir("files").join(name);
        fs::write(&path, content).unwrap();
        path
    }

    fn add(&self, library: &Library, name: &str) -> Work {
        let file = self.file(&format!("{name}.txt"), format!("The text of {name}. ").repeat(30_000).as_bytes());
        taken(library.add(&[file], &details(name)).unwrap())
    }

    /// A library with a published catalogue of these works, and its recovery code.
    fn kept(&self, name: &str, works: &[&str]) -> (Library, String) {
        let library = self.library(name);
        let new = library.init("Test").unwrap();
        let code = new.code.to_string();
        library.commit(new).unwrap();
        works.iter().for_each(|work| drop(self.add(&library, work)));
        library.publish().unwrap();
        (library, code)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn taken(added: Added) -> Work {
    match added {
        Added::Taken(work, _) => work,
        Added::Refused(books) => panic!("{books:?}"),
    }
}

/// A small book in EPUB with this in its only chapter.
fn epub(body: &str) -> Vec<u8> {
    let container = r#"<container xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles><rootfile full-path="book.opf"/></rootfiles></container>"#;
    let package = r#"<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="i"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="i">x</dc:identifier><dc:title>x</dc:title><dc:language>de</dc:language><meta property="dcterms:modified">2026-01-01T00:00:00Z</meta></metadata><manifest><item id="a" href="a.xhtml" media-type="application/xhtml+xml" properties="nav"/></manifest><spine><itemref idref="a"/></spine></package>"#;
    let chapter = format!(
        r#"<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops"><body><nav epub:type="toc"/>{body}</body></html>"#
    );
    let mut zip = ZipWriter::new(Vec::new(), "2026-01-01T00:00:00Z".parse().unwrap());
    zip.add("mimetype", b"application/epub+zip").unwrap();
    zip.add("META-INF/container.xml", container.as_bytes()).unwrap();
    zip.add("book.opf", package.as_bytes()).unwrap();
    zip.add("a.xhtml", chapter.as_bytes()).unwrap();
    zip.finish().unwrap()
}

fn details(title: &str) -> Details {
    Details {
        title: title.into(),
        kind: "text".into(),
        rights: "public-domain".into(),
        place: "*".into(),
        ..Details::default()
    }
}

fn copy_all(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_all(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// All files below a folder whose size is more than `least`.
fn files(folder: &Path, least: u64) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files(&path, least));
        } else if path.metadata().unwrap().len() > least {
            found.push(path);
        }
    }
    found
}

fn flip(path: &Path) {
    let mut bytes = fs::read(path).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    fs::write(path, bytes).unwrap();
}

fn only(mut reports: Vec<Report>) -> Report {
    assert_eq!(reports.len(), 1);
    reports.remove(0)
}

/// Takes the one catalogue of a copy that is new to the library.
fn follow_new(library: &Library, stick: &Path) -> Report {
    let (reports, unknown) = library.follow(stick, None).unwrap();
    assert!(reports.is_empty(), "nothing is taken in unasked");
    only(library.follow(stick, Some(unknown[0].0)).unwrap().0)
}

fn follow(library: &Library, stick: &Path) -> Report {
    only(library.follow(stick, None).unwrap().0)
}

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
    assert!(school.list().unwrap().0[0].contradiction);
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
    let new = keeper.change_key(None, &code, false).unwrap();
    assert!(new.planned);
    keeper.commit(new).unwrap();
    keeper.publish().unwrap();
    keeper.copy(&one).unwrap();
    let report = follow(&school, &one);
    assert_eq!((report.became, report.works.whole), (Became::Newer(Some(2)), 4));
    assert!(!school.list().unwrap().0[0].contradiction);
    // Whoever had the other branch comes back, too.
    let report = only(keeper.copy(&two).unwrap());
    assert_eq!((report.became, report.taken_back), (Became::Newer(Some(1)), true));
}

#[test]
fn a_new_key_goes_on_with_the_same_catalogue() {
    let place = Place::new();
    let (keeper, code) = place.kept("keeper", &["Faust"]);
    let stick = place.dir("stick");
    keeper.copy(&stick).unwrap();
    let school = place.library("school");
    let list = follow_new(&school, &stick).list;

    assert!(keeper.change_key(None, "not a code", false).is_err());
    let other = place.library("other").init("Other").unwrap().code.to_string();
    assert!(keeper.change_key(None, &other, false).is_err());
    let new = keeper.change_key(None, &code, false).unwrap();
    let second = new.code.to_string();
    keeper.commit(new).unwrap();
    assert!(keeper.change_key(None, &code, false).is_err(), "the old code is used up");
    place.add(&keeper, "Emma");
    keeper.publish().unwrap();
    keeper.copy(&stick).unwrap();
    let report = follow(&school, &stick);
    assert_eq!((report.list, report.became), (list, Became::Newer(Some(1))));

    // The device is gone; a stick and the code are left.
    drop(keeper);
    let rescue = place.library("rescue");
    follow_new(&rescue, &stick);
    assert!(rescue.change_key(Some(list), &second, false).is_err());
    let new = rescue.change_key(Some(list), &second, true).unwrap();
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
