// SPDX-License-Identifier: AGPL-3.0-or-later
//! Which key speaks for a list (protocol, 4.5).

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
}

impl Keys {
    /// Reads the founding record of `list` and works out which of `changes` count. Those that are not signed by the
    /// recovery key named before are passed over: anybody can write such a thing into a folder.
    pub fn read(
        source: &impl Source,
        list: &Sha256Hash,
        changes: &[Sha256Hash],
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
        for id in changes {
            const WHAT: &str = "change of key";
            let json =
                source.signed(id).map_err(|e| ListError::Unreadable(WHAT, e))?.ok_or(ListError::Missing(WHAT))?;
            let change = read::<KeyChange>(&json, id)?;
            if !read_changes.contains(&change) {
                read_changes.push(change);
            }
        }
        let mut keys = Keys {
            list: *list,
            epochs: vec![Epoch { id: *list, key, recovery: founding.recovery, last: None }],
            disputed: Vec::new(),
        };
        while keys.step(&read_changes) {}
        Ok((signed, founding, keys))
    }

    /// Takes the change that follows the newest one, if there is exactly one that counts. A key that spoke for the list
    /// before cannot come back: whose time a state belongs to is told by its key.
    fn step(&mut self, changes: &[(Signed, KeyChange)]) -> bool {
        let now = self.newest().clone();
        let mut planned = Vec::new();
        let mut emergencies = Vec::new();
        for (signed, change) in changes {
            let signer = HybridVerifyingKey(change.signer.0.clone());
            if change.list != self.list
                || change.after != now.id
                || signer.id() != now.recovery
                || change.key.0.len() != KEY_LEN
                || self.place(&HybridVerifyingKey(change.key.0.clone()).id()).is_some()
                || verify::<KeyChange>(signed, &signer).is_err()
            {
                continue;
            }
            match change.agreed(&now.key) {
                Some(true) => planned.push((signed.id(), change)),
                None => emergencies.push((signed.id(), change)),
                Some(false) => {}
            }
        }
        // Whoever has both keys beats whoever has only the recovery key.
        let counting = if planned.is_empty() { emergencies } else { planned };
        match counting.as_slice() {
            [] => false,
            [(id, change)] => {
                self.epochs.push(Epoch {
                    id: *id,
                    key: HybridVerifyingKey(change.key.0.clone()),
                    recovery: change.recovery,
                    last: Some(change.last),
                });
                true
            }
            many => {
                self.disputed = many.iter().map(|(id, _)| *id).collect();
                false
            }
        }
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
