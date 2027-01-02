// SPDX-License-Identifier: AGPL-3.0-or-later
//! Which key speaks for a list (protocol, 4.5).

use std::collections::BTreeSet;

use kernoid_core::{Sha256Hash, log::DeviceId};
use kernoid_crypt::{pq::HybridVerifyingKey, signed::Signed};
use serde_json::Value;

use crate::{
    Source, VERSION,
    list::{Founding, KEY_LEN, KeyChange, Kind, ListError, State, read, verify},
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
    /// Changes that a recovery key of this list signed, but that do not count.
    pub passed_over: Vec<Sha256Hash>,
    /// The keys of changes that a recovery key of this list signed, but that do not count. Their states are void.
    void: Vec<HybridVerifyingKey>,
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
            passed_over: Vec::new(),
            void: Vec::new(),
        };
        while keys.step(source, &read_changes, finals) {}
        (keys.passed_over, keys.void) = keys.void_keys(&read_changes);
        Ok((signed, founding, keys))
    }

    /// Takes the change that follows the newest one, if there is exactly one that counts. A key that spoke for the list
    /// before cannot come back: whose time a state belongs to is told by its key.
    fn step(&mut self, source: &impl Source, changes: &[(Signed, KeyChange)], finals: &BTreeSet<Sha256Hash>) -> bool {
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
                || self.wrong_last(source, &change.last)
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

    /// Whether `last` is shown to be no state that a key of this list signed up to now. What is missing or damaged shows
    /// nothing. The id covers the device, so nobody else can make it look like that.
    fn wrong_last(&self, source: &impl Source, last: &Sha256Hash) -> bool {
        if *last == self.list {
            return false;
        }
        let signed = source.signed(last).ok().flatten().and_then(|json| Signed::read(&json).ok());
        let Some(signed) = signed.filter(|signed| signed.id() == *last) else { return false };
        let Ok(state) = signed.event().payload::<Value>() else { return false };
        // What a newer version means by its members is not known.
        if state.get("v").is_some_and(|version| *version != VERSION) {
            return false;
        }
        let device = signed.event().device();
        let own = |epoch: &Epoch| epoch.key.id().hex().parse().is_ok_and(|own: DeviceId| own == *device);
        signed.event().kind != State::KIND
            || state.get("list").and_then(Value::as_str) != Some(&self.list.to_string())
            || !self.epochs.iter().any(own)
    }

    /// The ids and the keys of all changes that do not count, though the recovery key named before signed them – in a change that counts,
    /// or in another of these.
    fn void_keys(&self, changes: &[(Signed, KeyChange)]) -> (Vec<Sha256Hash>, Vec<HybridVerifyingKey>) {
        let counting =
            |id: &Sha256Hash| self.epochs.iter().any(|epoch| epoch.ids.contains(id)) || self.disputed.contains(id);
        let mut open: Vec<_> = changes.iter().filter(|(signed, _)| !counting(&signed.id())).collect();
        let mut named: BTreeSet<(Sha256Hash, Sha256Hash)> =
            self.epochs.iter().flat_map(|epoch| epoch.ids.iter().map(|id| (*id, epoch.recovery))).collect();
        let (mut ids, mut void) = (Vec::new(), Vec::new());
        loop {
            let (found, rest): (Vec<_>, Vec<_>) = open.into_iter().partition(|(signed, change)| {
                let signer = HybridVerifyingKey(change.signer.0.clone());
                change.list == self.list
                    && change.key.0.len() == KEY_LEN
                    && named.contains(&(change.after, signer.id()))
                    && verify::<KeyChange>(signed, &signer).is_ok()
            });
            if found.is_empty() {
                let disputed = |key: &HybridVerifyingKey| {
                    changes.iter().any(|(signed, c)| self.disputed.contains(&signed.id()) && c.key.0 == key.0)
                };
                void.retain(|key| !disputed(key));
                return (ids, void);
            }
            for (signed, change) in found {
                named.insert((signed.id(), change.recovery));
                ids.push(signed.id());
                void.push(HybridVerifyingKey(change.key.0.clone()));
            }
            open = rest;
        }
    }

    /// The key with this id, if it is one of a change that does not count.
    pub(crate) fn void(&self, key: &Sha256Hash) -> Option<&HybridVerifyingKey> {
        self.void.iter().find(|void| void.id() == *key)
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
