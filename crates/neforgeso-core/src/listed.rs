// SPDX-License-Identifier: AGPL-3.0-or-later
//! The entries of many states of one list. From one state to the next little changes, so a part is read again only where its
//! bytes differ from those of the last part that stood in its place. What is refused, and why, is the same as without that.

use std::{cell::RefCell, collections::BTreeMap, rc::Rc};

use kernoid_core::Sha256Hash;

use crate::{
    Source,
    catalogue::{
        Catalogue, Class, ContentError, Entry, PARTS_MOST, check_entry, check_shelves, decode, fetch, first_bits,
    },
};

/// An entry that is right by itself.
#[derive(Debug)]
struct Known {
    entry: Entry,
    /// The highest number of a state it names, as far as [`check_entry`] looks at it.
    highest: u64,
    /// Whether it has a cleared right without `since`: no state may have such a one.
    undated: bool,
}

impl Known {
    fn new(entry: Entry) -> Self {
        let cleared = || entry.rights.iter().filter(|right| right.cleared()).map(|right| right.since);
        let highest = cleared().flatten().chain([entry.changed]).max().unwrap_or(0);
        let undated = cleared().any(|since| since.is_none());
        Known { entry, highest, undated }
    }
}

/// A part of the entries of a state, in the order of the works.
#[derive(Debug)]
struct Part {
    hash: Option<Sha256Hash>,
    bytes: Vec<u8>,
    /// Where each entry ends in `bytes`. The first one begins at 1, each other one after the comma.
    ends: Vec<usize>,
    entries: Vec<Rc<Known>>,
    highest: u64,
    undated: bool,
    texts: u64,
}

impl Part {
    fn new(hash: Option<Sha256Hash>, bytes: Vec<u8>, ends: Vec<usize>, entries: Vec<Rc<Known>>) -> Self {
        let highest = entries.iter().map(|known| known.highest).max().unwrap_or(0);
        let undated = entries.iter().any(|known| known.undated);
        let texts = entries.iter().filter(|known| known.entry.class == Class::Text).count() as u64;
        Part { hash, bytes, ends, entries, highest, undated, texts }
    }

    /// Reads the part `number` of `parts`. `last` is one that stood there before.
    fn read(
        source: &impl Source,
        hash: &Sha256Hash,
        (number, parts): (u64, u64),
        last: Option<&Part>,
    ) -> Result<Self, ContentError> {
        const WHAT: &str = "a part";
        let bytes = fetch(source, hash, WHAT)?;
        let own = |entry: &Entry| first_bits(&entry.work, parts.trailing_zeros()) == number;
        if let Some((ends, entries)) = last.and_then(|last| last.changed_to(&bytes))
            && entries.first().is_none_or(|known| own(&known.entry))
            && entries.last().is_none_or(|known| own(&known.entry))
        {
            return Ok(Part::new(Some(*hash), bytes, ends, entries));
        }
        // From the start, also to say what is wrong.
        let form = |why: String| ContentError::Form(why);
        let mut entries: Vec<Rc<Known>> = Vec::new();
        let mut ends = Vec::new();
        for entry in decode::<Vec<Entry>>(&bytes, WHAT)? {
            entry.check().map_err(form)?;
            if !own(&entry) {
                return Err(form(format!("{} stands in a part that is not its own", entry.work)));
            }
            if entries.last().is_some_and(|last| last.entry.work >= entry.work) {
                return Err(form(format!("{} is out of order", entry.work)));
            }
            ends.push(end_of(&bytes, ends.last().map_or(1, |end| end + 1)));
            entries.push(Rc::new(Known::new(entry)));
        }
        Ok(Part::new(Some(*hash), bytes, ends, entries))
    }

    fn bytes_of(&self, at: usize) -> &[u8] {
        &self.bytes[if at == 0 { 1 } else { self.ends[at - 1] + 1 }..self.ends[at]]
    }

    /// The entries in `bytes`, and where they end; those that stand here as well are not read again. None if anything is
    /// wrong: an array is in canonical form if its members are, with one comma between two of them.
    fn changed_to(&self, bytes: &[u8]) -> Option<(Vec<usize>, Vec<Rc<Known>>)> {
        let (mut ends, mut entries) = (Vec::with_capacity(self.ends.len()), Vec::<Rc<Known>>::new());
        if bytes == b"[]" {
            return Some((ends, entries));
        }
        if bytes.first() != Some(&b'[') {
            return None;
        }
        let (mut at, mut old) = (1, 0);
        loop {
            let same = (old < self.entries.len()).then(|| self.bytes_of(old)).filter(|same| {
                // The bytes of an object end where it ends, whatever follows.
                bytes[at..].starts_with(same)
            });
            let end = match same {
                Some(same) => {
                    entries.push(self.entries[old].clone());
                    old += 1;
                    at + same.len()
                }
                None => {
                    let end = end_of(bytes, at);
                    // As a member of an array, so that it may be as deep as in the whole one.
                    let one = [b"[", &bytes[at..end], b"]"].concat();
                    let one: [Entry; 1] = decode::<Vec<Entry>>(&one, "a part").ok()?.try_into().ok()?;
                    let [entry] = one;
                    entry.check().ok()?;
                    while self.entries.get(old).is_some_and(|known| known.entry.work <= entry.work) {
                        old += 1;
                    }
                    entries.push(Rc::new(Known::new(entry)));
                    end
                }
            };
            if let [.., before, last] = &entries[..]
                && before.entry.work >= last.entry.work
            {
                return None;
            }
            ends.push(end);
            match &bytes[end..] {
                [b']'] => return Some((ends, entries)),
                [b',', _, ..] => at = end + 1,
                _ => return None,
            }
        }
    }
}

/// Where the member of an array that begins at `at` ends: at the next comma or bracket that is not inside of it.
fn end_of(json: &[u8], at: usize) -> usize {
    let (mut depth, mut text, mut escaped) = (0_usize, false, false);
    for (n, byte) in json.iter().enumerate().skip(at) {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if text => escaped = true,
            b'"' => text = !text,
            _ if text => {}
            b',' | b']' if depth == 0 => return n,
            b'[' | b'{' => depth += 1,
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    json.len()
}

/// The last part read at each place, by the number of parts and its own.
#[derive(Debug, Default)]
pub(crate) struct Latest(RefCell<BTreeMap<(u64, u64), Rc<Part>>>);

/// The entries of a state in their parts.
#[derive(Debug, Clone)]
pub(crate) struct Listed {
    parts: Vec<Rc<Part>>,
}

impl Listed {
    /// Reads the entries of a state: `count` in `parts` parts, listed in `index`.
    pub fn read(
        source: &impl Source,
        latest: &Latest,
        index: &Sha256Hash,
        parts: u64,
        count: u64,
    ) -> Result<Self, ContentError> {
        let form = |why: String| ContentError::Form(why);
        if !parts.is_power_of_two() || parts > PARTS_MOST {
            return Err(form(format!("{parts} parts")));
        }
        const INDEX: &str = "the index";
        let hashes: Vec<Sha256Hash> = decode(&fetch(source, index, INDEX)?, INDEX)?;
        if hashes.len() as u64 != parts {
            return Err(form(format!("the index names {} parts, the state {parts}", hashes.len())));
        }
        let read = |(number, hash): (u64, &Sha256Hash)| {
            let last = latest.0.borrow().get(&(parts, number)).cloned();
            if let Some(same) = last.as_ref().filter(|last| last.hash == Some(*hash)) {
                return Ok(same.clone());
            }
            let part = Rc::new(Part::read(source, hash, (number, parts), last.as_deref())?);
            latest.0.borrow_mut().insert((parts, number), part.clone());
            Ok(part)
        };
        let listed = Listed { parts: (0..).zip(&hashes).map(read).collect::<Result<_, ContentError>>()? };
        let there = listed.len();
        if there != count {
            return Err(form(format!("{there} entries, the state says {count}")));
        }
        Ok(listed)
    }

    fn len(&self) -> u64 {
        self.parts.iter().map(|part| part.entries.len() as u64).sum()
    }

    fn all(&self) -> impl Iterator<Item = &Rc<Known>> {
        self.parts.iter().flat_map(|part| &part.entries)
    }

    fn get(&self, work: &Sha256Hash) -> Option<&Entry> {
        let part = &self.parts[first_bits(work, self.parts.len().ilog2()) as usize].entries;
        part.binary_search_by_key(work, |known| known.entry.work).ok().map(|at| &part[at].entry)
    }

    /// Gives `tell` each work whose entry here is another one than in `old`, or stands in one of both only, in their order.
    fn compare<'a>(&'a self, old: &'a Listed, mut tell: impl FnMut(Option<&'a Entry>, Option<&'a Entry>)) {
        if self.parts.len() != old.parts.len() {
            return merge(self.all(), old.all(), &mut tell);
        }
        for (new, old) in self.parts.iter().zip(&old.parts) {
            if !Rc::ptr_eq(new, old) && (new.hash.is_none() || new.hash != old.hash) {
                merge(new.entries.iter(), old.entries.iter(), &mut tell);
            }
        }
    }

    /// The first work that stands here and not in `new`.
    pub fn gone_from(&self, new: &Listed) -> Option<Sha256Hash> {
        let mut gone = None;
        new.compare(self, |new, old| {
            if new.is_none() && gone.is_none() {
                gone = old.map(|old| old.work);
            }
        });
        gone
    }

    /// Whether a reader may take these entries with the state `number`, after those it took last with the state named
    /// there (protocol, 4.6).
    pub fn check_after(&self, number: u64, before: Option<(u64, &Listed)>) -> Result<(), ContentError> {
        if let Some(gone) = before.and_then(|(_, old)| old.gone_from(self)) {
            return Err(ContentError::Disappeared(gone));
        }
        self.check_dates(number, before)
    }

    /// The same, but works may be gone.
    pub fn check_dates(&self, number: u64, before: Option<(u64, &Listed)>) -> Result<(), ContentError> {
        let Some((taken, old)) = before else {
            return self.all().try_for_each(|known| check_entry(&known.entry, None, 0, number));
        };
        // An entry that stayed the same is right if it names no later state.
        if self.parts.iter().any(|part| part.undated || part.highest > number) {
            return self
                .all()
                .try_for_each(|known| check_entry(&known.entry, old.get(&known.entry.work), taken, number));
        }
        let mut found = Ok(());
        self.compare(old, |new, was| {
            if let (Some(new), Ok(())) = (new, &found) {
                found = check_entry(new, was, taken, number);
            }
        });
        found
    }

    /// Whether the shelves a state names are not more than the works allow, and not less than half the bits.
    pub fn check_shelves(&self, named: &BTreeMap<Class, u32>) -> Result<(), ContentError> {
        let texts = self.parts.iter().map(|part| part.texts).sum();
        check_shelves(named, texts, self.len() - texts)
    }

    pub fn into_catalogue(self) -> Catalogue {
        let mut entries = BTreeMap::new();
        for part in self.parts {
            let part = Rc::try_unwrap(part).map_or_else(|part| part.entries.clone(), |part| part.entries);
            entries.extend(part.into_iter().map(|known| {
                let entry = Rc::try_unwrap(known).map_or_else(|known| known.entry.clone(), |known| known.entry);
                (entry.work, entry)
            }));
        }
        Catalogue { entries }
    }
}

impl From<&Catalogue> for Listed {
    fn from(all: &Catalogue) -> Self {
        let entries = all.entries.values().map(|entry| Rc::new(Known::new(entry.clone()))).collect();
        Listed { parts: vec![Rc::new(Part::new(None, Vec::new(), Vec::new(), entries))] }
    }
}

fn merge<'a>(
    new: impl Iterator<Item = &'a Rc<Known>>,
    old: impl Iterator<Item = &'a Rc<Known>>,
    tell: &mut impl FnMut(Option<&'a Entry>, Option<&'a Entry>),
) {
    let (mut new, mut old) = (new.peekable(), old.peekable());
    loop {
        let order = match (new.peek(), old.peek()) {
            (Some(new), Some(old)) => new.entry.work.cmp(&old.entry.work),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => return,
        };
        let one = if order.is_le() { new.next() } else { None };
        let other = if order.is_ge() { old.next() } else { None };
        if !matches!((one, other), (Some(one), Some(other)) if Rc::ptr_eq(one, other)) {
            tell(one.map(|known| &known.entry), other.map(|known| &known.entry));
        }
    }
}

#[cfg(test)]
mod tests {
    use kernoid_core::to_canonical_vec;
    use serde_json::json;

    use super::*;

    #[derive(Default)]
    struct Memory(BTreeMap<Sha256Hash, Vec<u8>>);

    impl Source for Memory {
        fn signed(&self, _: &Sha256Hash) -> Result<Option<Vec<u8>>, String> {
            Ok(None)
        }

        fn bytes(&self, hash: &Sha256Hash) -> Result<Option<Vec<u8>>, String> {
            Ok(self.0.get(hash).cloned())
        }
    }

    impl Memory {
        fn add(&mut self, bytes: Vec<u8>) -> Sha256Hash {
            let hash = Sha256Hash::of(&bytes);
            self.0.insert(hash, bytes);
            hash
        }
    }

    /// Numbers that look random, the same ones each time.
    struct Dice(u64);

    impl Dice {
        fn below(&mut self, most: usize) -> usize {
            self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) as usize % most
        }
    }

    fn entry(n: usize, changed: usize) -> Entry {
        let title = ["Ein Buch", "\"]},{[\\", "a,b", "\\\"", "ü{"][changed % 5];
        serde_json::from_value(json!({
            "work": Sha256Hash::of(&n.to_be_bytes()), "title": title, "kind": "text", "size": 1, "class": "text",
            "changed": changed, "rights": [{ "in": "*", "status": "public-domain", "since": changed }],
            "more": [{ "a": [n, "]"] }, null],
        }))
        .unwrap()
    }

    /// Bytes that are nearly right, and some that are.
    fn spoil(bytes: &mut Vec<u8>, dice: &mut Dice) {
        let at = dice.below(bytes.len());
        let commas = (0..bytes.len()).filter(|n| bytes[*n..].starts_with(b",{\"by\""));
        let commas: Vec<usize> = commas.collect();
        match dice.below(8) {
            0 => drop(bytes.remove(at)),
            1 => bytes.insert(at, b",]}[\"\\ 0-"[dice.below(9)]),
            2 => bytes.truncate(at),
            3 => bytes.extend_from_within(at..),
            4 => bytes[at] = b",]}[\"\\ 0-"[dice.below(9)],
            5 if !commas.is_empty() => bytes[commas[dice.below(commas.len())]] = b';',
            6 => {
                // Too large for its class.
                let text = String::from_utf8(std::mem::take(bytes)).unwrap();
                *bytes = text.replacen("\"size\":1,", "\"size\":99999999,", 1).into_bytes();
            }
            _ => {
                // Twice the same entry, or one in the wrong place.
                let first = [&bytes[1..end_of(bytes, 1)], b","].concat();
                let at = if commas.is_empty() { 1 } else { commas[dice.below(commas.len())] + 1 };
                bytes.splice(at..at, first);
            }
        }
    }

    #[test]
    fn what_was_read_before_changes_nothing() {
        let (mut dice, latest, mut memory) = (Dice(7), Latest::default(), Memory::default());
        let mut all = Catalogue::default();
        let mut before: Option<(Listed, Catalogue)> = None;
        let (mut right, mut wrong, mut refused) = (0, 0, 0);
        for number in 1..1000_usize {
            for _ in 0..dice.below(4) {
                let n = dice.below(40);
                let entry = entry(n, (number + 1).saturating_sub(dice.below(3)));
                if dice.below(3) == 0 {
                    all.entries.remove(&entry.work)
                } else {
                    all.entries.insert(entry.work, entry)
                };
            }
            let parts = 1 << dice.below(3);
            let mut lists = vec![Vec::new(); parts];
            for (work, entry) in &all.entries {
                lists[first_bits(work, parts.ilog2()) as usize].push(entry);
            }
            if dice.below(5) == 0
                && let Some(at) = (1..parts).find(|at| !lists[at - 1].is_empty())
            {
                // The last one of a part stands at the beginning of the next.
                let last = lists[at - 1].pop().unwrap();
                lists[at].insert(0, last);
            }
            let spoiled = (dice.below(3) == 0).then(|| dice.below(parts));
            let mut hashes = Vec::new();
            for (n, list) in lists.iter().enumerate() {
                let mut bytes = to_canonical_vec(list).unwrap();
                if spoiled == Some(n) {
                    spoil(&mut bytes, &mut dice);
                }
                hashes.push(memory.add(bytes));
            }
            let index = memory.add(to_canonical_vec(&hashes).unwrap());
            let read = |latest| Listed::read(&memory, latest, &index, parts as u64, all.entries.len() as u64);
            let (fast, slow) = (read(&latest), read(&Latest::default()));
            match (fast, slow) {
                (Ok(fast), Ok(slow)) => {
                    let slow = slow.into_catalogue();
                    assert_eq!(fast.clone().into_catalogue(), slow, "{number}");
                    // Also compared with each other as if nothing were known of their parts.
                    if let Some((old, whole)) = &before {
                        for number in [number as u64 - 1, number as u64] {
                            let found = fast.check_after(number, Some((number - 1, old)));
                            let whole = Listed::from(whole);
                            assert_eq!(found, Listed::from(&slow).check_after(number, Some((number - 1, &whole))));
                            refused += u32::from(found.is_err());
                        }
                    }
                    before = Some((fast, slow));
                    right += 1;
                }
                (Err(fast), Err(slow)) => {
                    assert_eq!(fast, slow, "{number}");
                    wrong += 1;
                }
                (fast, slow) => panic!("{number}: {fast:?}, but {slow:?}"),
            }
        }
        assert!(right > 300 && wrong > 100 && refused > 100, "{right} {wrong} {refused}");
    }
}
