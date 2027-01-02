// SPDX-License-Identifier: AGPL-3.0-or-later
//! What this device remembers of a list beside its folder: since when it has followed which change of key, and the newest
//! state it took of each key.

use std::collections::{BTreeMap, BTreeSet};

use kernoid_core::Sha256Hash;
use neforgeso_core::keys::Keys;
use serde::{Deserialize, Serialize};

/// Whoever has a recovery key can sign as many changes as they like. To show that there are some, a few are enough.
const PASSED_OVER_MOST: usize = 100;
/// A state dated this long after a change of key was taken makes the change final (protocol, 4.5).
const FINAL_MS: u64 = 90 * 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Known {
    /// The changes of key that count, and since when.
    pub changes: BTreeMap<Sha256Hash, Followed>,
    /// The newest state taken of each key: its number and id. A thief's change of key can hide it from the folder.
    pub tips: BTreeMap<Sha256Hash, (u64, Sha256Hash)>,
    /// Ends of branches that were joined while nobody had their entries. Once they turn up, they are compared with the own
    /// state (protocol, 4.4). The first one has been there longest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unchecked: Vec<Sha256Hash>,
    /// Changes of key that the recovery key signed, but that do not count. They are shown, not followed (protocol, 4.5).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub passed_over: BTreeSet<Sha256Hash>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Followed {
    /// Unix, milliseconds.
    since: u64,
    pub last_word: bool,
}

impl Known {
    pub fn finals(&self) -> BTreeSet<Sha256Hash> {
        self.changes.iter().filter(|(_, followed)| followed.last_word).map(|(id, _)| *id).collect()
    }

    /// Notes which changes count now. `stands`: the key that signed the state the library has now, and its time. Only a
    /// state dated long after the change shows that the list went on with it; an old stick, seen again, shows nothing.
    pub fn note(&mut self, keys: &Keys, stands: Option<(Sha256Hash, u64)>, now_ms: u64) {
        self.pass_over(keys);
        let before = std::mem::take(&mut self.changes);
        let place = |key| keys.epochs().iter().position(|epoch| epoch.key.id() == key);
        let stands = stands.and_then(|(key, time)| Some((place(key)?, time)));
        for (at, epoch) in keys.epochs().iter().enumerate().skip(1) {
            let known: Vec<&Followed> = epoch.ids.iter().filter_map(|id| before.get(id)).collect();
            let since = known.iter().map(|followed| followed.since).fold(now_ms, u64::min);
            let went_on = stands.is_some_and(|(place, time)| place >= at && time >= since.saturating_add(FINAL_MS));
            let last_word = known.iter().any(|followed| followed.last_word) || went_on;
            self.changes.extend(epoch.ids.iter().map(|id| (*id, Followed { since, last_word })));
        }
    }

    /// Remembers the changes of key that do not count.
    pub fn pass_over(&mut self, keys: &Keys) {
        for id in &keys.passed_over {
            if self.passed_over.len() < PASSED_OVER_MOST {
                self.passed_over.insert(*id);
            }
        }
    }

    pub fn took(&mut self, key: Sha256Hash, number: u64, state: Sha256Hash) {
        let tip = self.tips.entry(key).or_insert((number, state));
        if number > tip.0 {
            *tip = (number, state);
        }
    }
}

#[cfg(test)]
mod tests {
    use kernoid_crypt::pq::HybridKeys;
    use neforgeso_core::{
        DOMAIN, Source,
        list::{change_key, found},
    };

    use super::*;

    struct Memory(BTreeMap<Sha256Hash, Vec<u8>>);

    impl Source for Memory {
        fn signed(&self, id: &Sha256Hash) -> Result<Option<Vec<u8>>, String> {
            Ok(self.0.get(id).cloned())
        }
        fn bytes(&self, _: &Sha256Hash) -> Result<Option<Vec<u8>>, String> {
            Ok(None)
        }
    }

    /// Whoever hands a thief's old stick to a reader again and again must not win by that.
    #[test]
    fn only_a_state_dated_later_makes_a_change_final() {
        const DAY: u64 = 86_400_000;
        let keys = |seed| HybridKeys::from_seed(DOMAIN, [seed; 32]);
        let start = 1_800_000_000_000;
        let founding = found(&keys(1), keys(2).verifying(), "Test", start);
        let mut all = Memory(BTreeMap::from([(founding.id(), founding.to_canonical())]));
        let read = |all: &Memory, changes: &[Sha256Hash]| {
            Keys::read(all, &founding.id(), changes, &BTreeSet::new()).unwrap().2
        };
        let first = read(&all, &[]);
        let pair = (keys(3), keys(4));
        let pair = (pair.0.verifying(), pair.1.verifying());
        let change = change_key(founding.id(), first.newest(), &keys(2), None, pair, None, start);
        all.0.insert(change.id(), change.to_canonical());
        let now = read(&all, &[change.id()]);
        let (old, new) = (keys(1).verifying().id(), keys(3).verifying().id());

        let mut known = Known::default();
        known.note(&now, Some((new, start)), start);
        for (stands, later, last_word) in [
            (Some((new, start)), 91, false),
            (Some((new, start + 89 * DAY)), 400, false),
            (Some((old, start + 91 * DAY)), 400, false),
            (None, 400, false),
            (Some((new, start + 90 * DAY)), 90, true),
            // What is final stays so.
            (Some((new, start)), 91, true),
        ] {
            known.note(&now, stands, start + later * DAY);
            assert_eq!(known.finals().contains(&change.id()), last_word, "{stands:?} {later}");
        }
    }
}
