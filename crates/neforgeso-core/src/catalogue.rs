// SPDX-License-Identifier: AGPL-3.0-or-later
//! What stands in a catalogue (protocol, 4.2 and 4.6): entries, their parts and index, and the rules by which a new
//! state of a catalogue is refused.

use std::{collections::BTreeMap, fmt};

use kernoid_core::{Sha256Hash, canonicalize, to_canonical_vec};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

use crate::{PART_MOST, Source, there};

/// The size up to which a work is of the class `text`.
pub const TEXT_MOST: u64 = 64 << 20;
/// How many works a shelf holds at least, on average.
pub const SHELF_LEAST: u64 = 250;
/// What a part stays below when it is written.
const PART_AIM: usize = 1 << 20;
/// The largest entry (protocol, 11).
pub const ENTRY_MOST: usize = 64 << 10;
/// More parts than this are not read (protocol, 11).
pub(crate) const PARTS_MOST: u64 = 1 << 15;

fn safe<'de, D: Deserializer<'de>>(from: D) -> Result<Option<u64>, D::Error> {
    kernoid_core::safe_u64(from).map(Some)
}

/// Whether a work is small enough to be kept in many copies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Class {
    Text,
    Large,
}

impl Class {
    pub fn of(size: u64) -> Self {
        if size <= TEXT_MOST { Class::Text } else { Class::Large }
    }
}

impl fmt::Display for Class {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Class::Text => "text",
            Class::Large => "large",
        })
    }
}

/// What the catalogue has recorded about the rights in a country, or everywhere (`*`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Right {
    #[serde(rename = "in")]
    pub place: String,
    /// `public-domain`, `licence`, `consent` or `unknown`; one this program does not know counts as not cleared.
    pub status: String,
    /// The number of the state since which it has been cleared without a break.
    #[serde(default, deserialize_with = "safe", skip_serializing_if = "Option::is_none")]
    pub since: Option<u64>,
    #[serde(flatten)]
    pub more: Map<String, Value>,
}

impl Right {
    /// A right for a place that is none counts as not cleared: a slip of the keeper must not stop the whole catalogue.
    pub fn cleared(&self) -> bool {
        let country = self.place.len() == 2 && self.place.bytes().all(|b| b.is_ascii_uppercase());
        (country || self.place == "*") && matches!(self.status.as_str(), "public-domain" | "licence" | "consent")
    }
}

/// An entry. Members this program does not know are kept in `more`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub work: Sha256Hash,
    pub title: String,
    #[serde(default)]
    pub by: Vec<String>,
    #[serde(default)]
    pub lang: Vec<String>,
    #[serde(default, deserialize_with = "there", skip_serializing_if = "Option::is_none")]
    pub made: Option<String>,
    pub kind: String,
    #[serde(default, deserialize_with = "there", skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(deserialize_with = "kernoid_core::safe_u64")]
    pub size: u64,
    pub class: Class,
    /// The number of the state in which the entry was added, or its class last changed. Set by [`Catalogue::renew`].
    #[serde(deserialize_with = "kernoid_core::safe_u64")]
    pub changed: u64,
    #[serde(default)]
    pub rights: Vec<Right>,
    #[serde(flatten)]
    pub more: Map<String, Value>,
}

impl Entry {
    /// What an entry has to be by itself, whatever the state before says.
    pub fn check(&self) -> Result<(), String> {
        if to_canonical_vec(self).map_err(|e| e.to_string())?.len() > ENTRY_MOST {
            return Err(format!("the entry of {} is larger than 64 KiB", self.work));
        }
        if self.class != Class::of(self.size) {
            return Err(format!("{} is not of the class {} by its size", self.work, self.class));
        }
        let mut places: Vec<&str> = self.rights.iter().map(|right| right.place.as_str()).collect();
        places.sort_unstable();
        if places.windows(2).any(|two| two[0] == two[1]) {
            return Err(format!("the entry of {} names the rights of a country twice", self.work));
        }
        Ok(())
    }
}

/// Why the content of a state is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ContentError {
    #[error("{0} is missing")]
    Missing(&'static str),
    #[error("{0} cannot be read: {1}")]
    Unreadable(&'static str, String),
    /// Not what the keeper signed: nothing that says anything about the list.
    #[error("{0} is damaged: {1}")]
    Damaged(&'static str, String),
    #[error("the index or the parts do not fit the state: {0}")]
    Form(String),
    #[error("the entry of {0} has disappeared")]
    Disappeared(Sha256Hash),
    #[error("the entry of {0} claims to have been there before")]
    Backdated(Sha256Hash),
    #[error("the entry of {0} claims rights that were cleared before")]
    RightsBackdated(Sha256Hash),
    #[error("more shelves of the class {0} than the works allow, or far fewer")]
    Shelves(Class),
}

/// The entries of a state, by the name of the work.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Catalogue {
    pub entries: BTreeMap<Sha256Hash, Entry>,
}

/// A catalogue as bytes.
#[derive(Debug, Clone)]
pub struct Parts {
    pub parts: Vec<Vec<u8>>,
    pub index: Vec<u8>,
}

/// The number the first `bits` bits of a hash make.
fn first_bits(hash: &Sha256Hash, bits: u32) -> u64 {
    let first = u64::from_be_bytes(hash.0[..8].try_into().expect("8 bytes"));
    if bits == 0 { 0 } else { first >> (64 - bits) }
}

impl Catalogue {
    /// The parts – as few as stay below 1 MiB – and their index.
    pub fn to_parts(&self) -> Parts {
        let json: Vec<(Sha256Hash, Vec<u8>)> = self
            .entries
            .iter()
            .map(|(work, entry)| (*work, to_canonical_vec(entry).expect("an entry has a canonical encoding")))
            .collect();
        let mut bits = 0;
        loop {
            let mut parts = vec![vec![b'[']; 1 << bits];
            for (work, entry) in &json {
                let part = &mut parts[first_bits(work, bits) as usize];
                if part.len() > 1 {
                    part.push(b',');
                }
                part.extend_from_slice(entry);
            }
            parts.iter_mut().for_each(|part| part.push(b']'));
            if parts.iter().all(|part| part.len() <= PART_AIM) || 1 << (bits + 1) > PARTS_MOST {
                let hashes: Vec<Sha256Hash> = parts.iter().map(|part| Sha256Hash::of(part)).collect();
                let index = to_canonical_vec(&hashes).expect("hashes have a canonical encoding");
                return Parts { parts, index };
            }
            bits += 1;
        }
    }

    /// Reads the entries of a state: `count` in `parts` parts, listed in `index`.
    pub fn read(source: &impl Source, index: &Sha256Hash, parts: u64, count: u64) -> Result<Self, ContentError> {
        let form = |why: String| ContentError::Form(why);
        if !parts.is_power_of_two() || parts > PARTS_MOST {
            return Err(form(format!("{parts} parts")));
        }
        let hashes: Vec<Sha256Hash> = fetch(source, index, "the index")?;
        if hashes.len() as u64 != parts {
            return Err(form(format!("the index names {} parts, the state {parts}", hashes.len())));
        }
        let mut entries = BTreeMap::new();
        for (number, hash) in hashes.iter().enumerate() {
            let part: Vec<Entry> = fetch(source, hash, "a part")?;
            for entry in part {
                entry.check().map_err(form)?;
                if first_bits(&entry.work, parts.trailing_zeros()) != number as u64 {
                    return Err(form(format!("{} stands in a part that is not its own", entry.work)));
                }
                if entries.last_key_value().is_some_and(|(last, _)| *last >= entry.work) {
                    return Err(form(format!("{} is out of order", entry.work)));
                }
                entries.insert(entry.work, entry);
            }
        }
        if entries.len() as u64 != count {
            return Err(form(format!("{} entries, the state says {count}", entries.len())));
        }
        Ok(Catalogue { entries })
    }

    /// Whether a reader may take these entries with the state `number`, after those it took last with the state named
    /// there (protocol, 4.6).
    pub fn check_after(&self, number: u64, before: Option<(u64, &Catalogue)>) -> Result<(), ContentError> {
        let (taken, old) = before.map_or((0, None), |(number, old)| (number, Some(old)));
        if let Some(gone) = old.and_then(|old| old.without(self).next()) {
            return Err(ContentError::Disappeared(gone));
        }
        let fresh = |named: u64| named > taken && named <= number;
        // Also if the one before had the same: that one may have been refused.
        let kept = |was: u64, named: u64| was == named && named <= number;
        for (work, entry) in &self.entries {
            let was = old.and_then(|old| old.entries.get(work));
            let fine = match was {
                // What was there may only move forward: a lower number would claim that pledges have long covered it.
                Some(was) if was.class == entry.class => kept(was.changed, entry.changed) || fresh(entry.changed),
                _ => fresh(entry.changed),
            };
            if !fine {
                return Err(ContentError::Backdated(*work));
            }
            for right in entry.rights.iter().filter(|right| right.cleared()) {
                let was = was
                    .and_then(|was| was.rights.iter().find(|r| r.place == right.place && r.cleared()))
                    .map(|was| was.since);
                let fine = match (was, right.since) {
                    (Some(Some(was)), Some(since)) if kept(was, since) => true,
                    (_, Some(since)) => fresh(since),
                    (_, None) => false,
                };
                if !fine {
                    return Err(ContentError::RightsBackdated(*work));
                }
            }
        }
        Ok(())
    }

    /// The works that stand here and not in `other`.
    pub fn without(&self, other: &Catalogue) -> impl Iterator<Item = Sha256Hash> {
        self.entries.keys().filter(|work| !other.entries.contains_key(work)).copied()
    }

    /// Sets `changed` and `since` for the state `number` that follows `before`, whatever the entries said.
    pub fn renew(&mut self, number: u64, before: Option<&Catalogue>) {
        for (work, entry) in &mut self.entries {
            let was = before.and_then(|before| before.entries.get(work));
            entry.changed = was.filter(|was| was.class == entry.class).map_or(number, |was| was.changed);
            for right in &mut entry.rights {
                let was = was.and_then(|was| was.rights.iter().find(|r| r.place == right.place && r.cleared()));
                right.since = right.cleared().then(|| was.and_then(|was| was.since).unwrap_or(number));
            }
        }
    }

    fn count(&self, class: Class) -> u64 {
        self.entries.values().filter(|entry| entry.class == class).count() as u64
    }

    /// The bits a catalogue with these works may use for the shelves of each class.
    pub fn shelves(&self) -> BTreeMap<Class, u32> {
        [Class::Text, Class::Large].map(|class| (class, (self.count(class) / SHELF_LEAST).max(1).ilog2())).into()
    }

    /// Whether the shelves a state names are not more than the works allow, and not less than half the bits.
    pub fn check_shelves(&self, named: &BTreeMap<Class, u32>) -> Result<(), ContentError> {
        let allowed = self.shelves();
        let bits = |class| named.get(class).copied().unwrap_or(0);
        match allowed.iter().find(|(class, most)| bits(class) > **most || bits(class) < **most / 2) {
            Some((class, _)) => Err(ContentError::Shelves(*class)),
            None => Ok(()),
        }
    }
}

fn fetch<T: serde::de::DeserializeOwned>(
    source: &impl Source,
    hash: &Sha256Hash,
    what: &'static str,
) -> Result<T, ContentError> {
    let bytes = source.bytes(hash).map_err(|e| ContentError::Damaged(what, e))?.ok_or(ContentError::Missing(what))?;
    if Sha256Hash::of(&bytes) != *hash {
        return Err(ContentError::Damaged(what, "it does not have its hash".into()));
    }
    if bytes.len() > PART_MOST {
        return Err(ContentError::Unreadable(what, "it is larger than 16 MiB".into()));
    }
    // Refuses two members of the same name, too.
    if canonicalize(&bytes).map_err(|e| ContentError::Unreadable(what, e.to_string()))? != bytes {
        return Err(ContentError::Unreadable(what, "it is not in canonical form".into()));
    }
    if !crate::list::whole_numbers_in(&bytes) {
        return Err(ContentError::Unreadable(what, "a number is below 0".into()));
    }
    serde_json::from_slice(&bytes).map_err(|e| ContentError::Unreadable(what, e.to_string()))
}
