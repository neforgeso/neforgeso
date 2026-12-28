// SPDX-License-Identifier: AGPL-3.0-or-later
//! What this device remembers of a list beside its folder: since when it has followed which change of key, and the newest
//! state it took of each key.

use std::collections::{BTreeMap, BTreeSet};

use kernoid_core::Sha256Hash;
use neforgeso_core::keys::Keys;
use serde::{Deserialize, Serialize};

/// After this time a change of key is final (protocol, 4.5).
const FINAL_MS: u64 = 90 * 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Known {
    /// The changes of key that count, and since when.
    pub changes: BTreeMap<Sha256Hash, Followed>,
    /// The newest state taken of each key: its number and id. A thief's change of key can hide it from the folder.
    pub tips: BTreeMap<Sha256Hash, (u64, Sha256Hash)>,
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

    /// Notes which changes count now. `heard`: the list has just been seen elsewhere, without a rival to them.
    pub fn note(&mut self, keys: &Keys, heard: bool, now_ms: u64) {
        let before = std::mem::take(&mut self.changes);
        for epoch in &keys.epochs()[1..] {
            let known: Vec<&Followed> = epoch.ids.iter().filter_map(|id| before.get(id)).collect();
            let since = known.iter().map(|followed| followed.since).fold(now_ms, u64::min);
            let last_word = known.iter().any(|followed| followed.last_word) || heard && now_ms - since >= FINAL_MS;
            self.changes.extend(epoch.ids.iter().map(|id| (*id, Followed { since, last_word })));
        }
    }

    pub fn took(&mut self, key: Sha256Hash, number: u64, state: Sha256Hash) {
        let tip = self.tips.entry(key).or_insert((number, state));
        if number > tip.0 {
            *tip = (number, state);
        }
    }
}
