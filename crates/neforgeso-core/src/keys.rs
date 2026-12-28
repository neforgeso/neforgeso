// SPDX-License-Identifier: AGPL-3.0-or-later
//! Which key speaks for a list (protocol, 4.5).

use std::collections::BTreeSet;

use kernoid_core::Sha256Hash;
use kernoid_crypt::{pq::HybridVerifyingKey, signed::Signed};

use crate::{
    Source,
    list::{Founding, KEY_LEN, KeyChange, ListError, read, verify},
};

/// The time one key speaks for a list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Epoch {
    /// The change of key it begins with, or the founding record.
    pub id: Sha256Hash,
    /// All ids of that change: the same change may have been signed more than once.
    pub ids: Vec<Sha256Hash>,
    /// Whether the key before agreed to the change.
    pub planned: bool,
    pub key: HybridVerifyingKey,
    pub recovery: Sha256Hash,
    /// The last state of the key before; none for the first key.
    pub last: Option<Sha256Hash>,
}

/// The keys of a list, the first one first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keys {
    list: Sha256Hash,
    epochs: Vec<Epoch>,
    /// Changes of key that contradict each other after the newest one. While there are any, the list stands still.
    pub disputed: Vec<Sha256Hash>,
    /// Changes that would count if the reader had not followed another one for so long that it is final.
    pub late: Vec<Sha256Hash>,
    /// Changes that are not there or cannot be read. They are passed over.
    pub missing: Vec<Sha256Hash>,
}

impl Keys {
    /// Reads the founding record of `list` and works out which of `changes` count. Those that are not signed by the
    /// recovery key named before are passed over: anybody can write such a thing into a folder. Those in `finals` count
    /// whatever else turned up later.
    pub fn read(
        source: &impl Source,
        list: &Sha256Hash,
        changes: &[Sha256Hash],
        finals: &BTreeSet<Sha256Hash>,
    ) -> Result<(Signed, Founding, Self), ListError> {
        const WHAT: &str = "founding record";
        let json = source.signed(list).map_err(|e| ListError::Unreadable(WHAT, e))?.ok_or(ListError::Missing(WHAT))?;
        let (signed, founding) = read::<Founding>(&json, list)?;
        let key = HybridVerifyingKey(founding.key.0.clone());
        verify::<Founding>(&signed, &key)?;
        if founding.list_kind != "catalogue" {
            return Err(ListError::Unreadable(WHAT, format!("a list of the kind {:?}", founding.list_kind)));
        }
        let mut read_changes = Vec::new();
        let mut missing = Vec::new();
        for id in BTreeSet::from_iter(changes) {
            match source.signed(id).ok().flatten().and_then(|json| read::<KeyChange>(&json, id).ok()) {
                Some(change) => read_changes.push(change),
                None => missing.push(*id),
            }
        }
        let mut keys = Keys {
            list: *list,
            epochs: vec![Epoch {
                id: *list,
                ids: vec![*list],
                planned: true,
                key,
                recovery: founding.recovery,
                last: None,
            }],
            disputed: Vec::new(),
            late: Vec::new(),
            missing,
        };
        while keys.step(&read_changes, finals) {}
        Ok((signed, founding, keys))
    }

    /// Takes the change that follows the newest one, if there is exactly one that counts. A key that spoke for the list
    /// before cannot come back: whose time a state belongs to is told by its key.
    fn step(&mut self, changes: &[(Signed, KeyChange)], finals: &BTreeSet<Sha256Hash>) -> bool {
        let now = self.newest().clone();
        let mut next: Vec<Epoch> = Vec::new();
        for (signed, change) in changes {
            let signer = HybridVerifyingKey(change.signer.0.clone());
            if change.list != self.list
                || !now.ids.contains(&change.after)
                || signer.id() != now.recovery
                || change.key.0.len() != KEY_LEN
                || self.place(&HybridVerifyingKey(change.key.0.clone()).id()).is_some()
                || verify::<KeyChange>(signed, &signer).is_err()
            {
                continue;
            }
            let planned = match change.agreed(&now.key) {
                Some(true) => true,
                None => false,
                Some(false) => continue,
            };
            let (key, last) = (HybridVerifyingKey(change.key.0.clone()), Some(change.last));
            // The changes come in the order of their ids, so the first id is the same for everybody.
            match next.iter_mut().find(|one| (&one.key, one.recovery, one.last) == (&key, change.recovery, last)) {
                Some(same) => {
                    same.ids.push(signed.id());
                    same.planned |= planned;
                }
                None => next.push(Epoch {
                    id: signed.id(),
                    ids: vec![signed.id()],
                    planned,
                    key,
                    recovery: change.recovery,
                    last,
                }),
            }
        }
        let ids = |epochs: Vec<Epoch>| epochs.into_iter().flat_map(|epoch| epoch.ids);
        if let Some(at) = next.iter().position(|one| one.ids.iter().any(|id| finals.contains(id))) {
            let counts = next.swap_remove(at);
            next.retain(|other| other.planned || !counts.planned);
            self.late.extend(ids(next));
            self.epochs.push(counts);
            return true;
        }
        // Whoever has both keys beats whoever has only the recovery key.
        if next.iter().any(|one| one.planned) {
            next.retain(|one| one.planned);
        }
        if next.len() > 1 {
            self.disputed = ids(next).collect();
            return false;
        }
        let found = !next.is_empty();
        self.epochs.append(&mut next);
        found
    }

    /// The keys up to where changes contradict each other: what stood before stays valid.
    pub fn undisputed(&self) -> Self {
        Keys { disputed: Vec::new(), ..self.clone() }
    }

    /// The ids of all changes that count, and of those that contradict each other.
    pub fn changes(&self) -> Vec<Sha256Hash> {
        self.epochs[1..].iter().flat_map(|epoch| &epoch.ids).chain(&self.disputed).copied().collect()
    }

    pub fn list(&self) -> Sha256Hash {
        self.list
    }

    /// The key that speaks for the list now.
    pub fn newest(&self) -> &Epoch {
        self.epochs.last().expect("a list has a first key")
    }

    pub fn epochs(&self) -> &[Epoch] {
        &self.epochs
    }

    /// The place of a key in the order of the list's keys.
    pub(crate) fn place(&self, key: &Sha256Hash) -> Option<usize> {
        self.epochs.iter().position(|epoch| epoch.key.id() == *key)
    }
}
