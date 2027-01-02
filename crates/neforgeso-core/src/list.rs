// SPDX-License-Identifier: AGPL-3.0-or-later
//! The signed objects of a list (protocol, 4.1, 4.3 and 4.5): its founding record, its states and its changes of key –
//! read, and written by the keeper.

use std::collections::BTreeMap;

use kernoid_core::{
    Bytes, Sha256Hash,
    log::{Clock, Event, EventHash, Hlc},
    to_canonical_vec,
};
use kernoid_crypt::{
    pq::{HybridKeys, HybridVerifyingKey},
    signed::{Signed, device_of},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

use crate::{
    DOMAIN, SIGNED_MOST, VERSION,
    catalogue::{Catalogue, Class, Parts},
    follow::{AHEAD_MS, Head},
    keys::{Epoch, Keys},
    there,
};

/// The bytes of a verifying key.
pub const KEY_LEN: usize = 1984;
/// What the current key signs of a planned change of key, before the statement.
const KEY_LABEL: &[u8] = b"neforgeso key v0\0";

/// Why a signed object is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ListError {
    #[error("the {0} is missing")]
    Missing(&'static str),
    #[error("the {0} cannot be read: {1}")]
    Unreadable(&'static str, String),
    #[error("the {0} is not the one that was asked for")]
    Other(&'static str),
    #[error("the signature of the {0} is not valid")]
    Signature(&'static str),
    #[error("the {0} is of version {1}; only a newer program can read it")]
    Version(&'static str, String),
}

/// The founding record. Its id is the id of the list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Founding {
    pub kind: String,
    pub v: u64,
    pub list_kind: String,
    pub name: String,
    pub key: Bytes,
    /// The id of the key that alone can change the key.
    pub recovery: Sha256Hash,
    /// The log an official list is entered in.
    #[serde(default, deserialize_with = "there", skip_serializing_if = "Option::is_none")]
    pub log: Option<String>,
}

/// What a list contains at one point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub kind: String,
    pub v: u64,
    pub list: Sha256Hash,
    #[serde(deserialize_with = "kernoid_core::safe_u64")]
    pub number: u64,
    /// The state before, or the founding record.
    pub previous: Sha256Hash,
    /// The last state before this one whose number is divisible by 100.
    #[serde(default, deserialize_with = "there", skip_serializing_if = "Option::is_none")]
    pub earlier: Option<Sha256Hash>,
    /// The newest change of key.
    #[serde(default, deserialize_with = "there", skip_serializing_if = "Option::is_none")]
    pub keys: Option<Sha256Hash>,
    #[serde(deserialize_with = "kernoid_core::safe_u64")]
    pub count: u64,
    #[serde(deserialize_with = "kernoid_core::safe_u64")]
    pub parts: u64,
    pub index: Sha256Hash,
    /// The bits used for the shelves of each class.
    #[serde(default)]
    pub shelves: BTreeMap<Class, u32>,
    /// The ends of all branches of a contradiction that this state resolves, `previous` among them.
    #[serde(default, deserialize_with = "there", skip_serializing_if = "Option::is_none")]
    pub resumes: Option<Vec<Sha256Hash>>,
}

/// A change of key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyChange {
    pub kind: String,
    pub v: u64,
    pub list: Sha256Hash,
    /// The change before it, or the founding record.
    pub after: Sha256Hash,
    pub key: Bytes,
    pub recovery: Sha256Hash,
    /// The last state that counts with the old key; the founding record if there is none.
    pub last: Sha256Hash,
    /// The recovery key that signs this.
    pub signer: Bytes,
    /// The current key's signature over the statement without this member; without it the change is an emergency.
    #[serde(default, deserialize_with = "there", skip_serializing_if = "Option::is_none")]
    pub current: Option<Bytes>,
}

/// A kind of signed object of this protocol.
pub trait Kind: Serialize + DeserializeOwned {
    const KIND: &'static str;
    /// What people call it, for errors.
    const WHAT: &'static str;
}

macro_rules! kind {
    ($name:ty, $kind:literal, $what:literal) => {
        impl Kind for $name {
            const KIND: &'static str = $kind;
            const WHAT: &'static str = $what;
        }
    };
}
kind!(Founding, "neforgeso_list", "founding record");
kind!(State, "neforgeso_state", "state");
kind!(KeyChange, "neforgeso_key", "change of key");

/// Reads the object `id` of the kind `T` – its form only; the signature is checked with [`verify`].
pub fn read<T: Kind>(json: &[u8], id: &Sha256Hash) -> Result<(Signed, T), ListError> {
    let unreadable = |e: String| ListError::Unreadable(T::WHAT, e);
    if json.len() > SIGNED_MOST {
        return Err(unreadable("it is larger than 64 KiB".into()));
    }
    let signed = Signed::read(json).map_err(|e| unreadable(e.to_string()))?;
    if signed.id() != *id {
        return Err(ListError::Other(T::WHAT));
    }
    if signed.event().kind != T::KIND {
        return Err(unreadable(format!("it is a {:?}", signed.event().kind)));
    }
    if !whole_numbers(&signed) {
        return Err(unreadable("a number is below 0".into()));
    }
    // Before anything else: what a newer version means by the other members is not known.
    let all: Value = signed.event().payload().map_err(|e| unreadable(e.to_string()))?;
    match all.get("v") {
        Some(version) if *version != VERSION => return Err(ListError::Version(T::WHAT, version.to_string())),
        _ => {}
    }
    let payload = signed.event().payload().map_err(|e| unreadable(e.to_string()))?;
    Ok((signed, payload))
}

/// How many ends of branches one state resolves at most, and how many of a list a reader keeps in mind (protocol, 4.4).
pub const ENDS_MOST: usize = 100;

/// How many states a list may have: as many as its newest one leads to by `previous` or `resumes`, itself counted
/// (protocol, 4.3).
pub const STATES_MOST: usize = 10_000;

/// Whether no number is below 0, also in members that are not known. That it is whole and not too large is part of the
/// canonical form.
fn whole_numbers(signed: &Signed) -> bool {
    signed.event().payload().is_ok_and(|all: Value| whole(&all))
}

fn whole(value: &Value) -> bool {
    match value {
        Value::Number(number) => number.is_u64(),
        Value::Array(all) => all.iter().all(whole),
        Value::Object(all) => all.values().all(whole),
        _ => true,
    }
}

/// The same for canonical JSON. Only where a number below 0 might stand is it read for this.
pub(crate) fn whole_numbers_in(json: &[u8]) -> bool {
    let sign = |two: &[u8]| two[1] == b'-' && matches!(two[0], b':' | b',' | b'[');
    !json.windows(2).any(sign) || serde_json::from_slice(json).is_ok_and(|all| whole(&all))
}

/// Whether `key` signed the object of the kind `T`.
pub fn verify<T: Kind>(signed: &Signed, key: &HybridVerifyingKey) -> Result<(), ListError> {
    signed.verify(DOMAIN, key).map(drop).map_err(|_| ListError::Signature(T::WHAT))
}

impl State {
    /// A state that is whole, but has not the form of one: with what is needed to go on to the one before it.
    pub(crate) fn without_form(json: &[u8], id: &Sha256Hash) -> Option<(Signed, State)> {
        #[derive(Deserialize)]
        struct Least {
            list: Sha256Hash,
            previous: Sha256Hash,
            #[serde(default)]
            number: Value,
            #[serde(default)]
            resumes: Value,
        }
        let signed = Signed::read(json).ok().filter(|_| json.len() <= SIGNED_MOST)?;
        if signed.id() != *id || signed.event().kind != Self::KIND || !whole_numbers(&signed) {
            return None;
        }
        let Least { list, previous, number, resumes } = signed.event().payload().ok()?;
        let state = State {
            kind: Self::KIND.into(),
            v: VERSION,
            list,
            number: number.as_u64().unwrap_or(0),
            previous,
            earlier: None,
            keys: None,
            count: 0,
            parts: 0,
            index: *id,
            shelves: BTreeMap::new(),
            // Whatever else stands there: an id names a branch.
            resumes: resumes.as_array().map(|ids| ids.iter().filter_map(|id| id.as_str()?.parse().ok()).collect()),
        };
        Some((signed, state))
    }
}

impl KeyChange {
    fn statement(&self) -> Vec<u8> {
        let bare = KeyChange { current: None, ..self.clone() };
        [KEY_LABEL, &to_canonical_vec(&bare).expect("a change of key has a canonical encoding")].concat()
    }

    /// Whether `key` agreed to the change: `None` if it says nothing, for an emergency.
    pub fn agreed(&self, key: &HybridVerifyingKey) -> Option<bool> {
        self.current.as_ref().map(|current| key.verify(DOMAIN, &self.statement(), &current.0))
    }
}

/// Signs `payload` as the event after `last` in the chain of this key; as the first one without it.
fn sign(keys: &HybridKeys, last: Option<(&Hlc, u64, EventHash)>, payload: &impl Serialize, now_ms: u64) -> Signed {
    let mut clock = Clock::new(device_of(keys.verifying()));
    let (mut seq, mut prev) = (1, None);
    if let Some((time, number, id)) = last {
        // A clock that was wrong once must not date all later states.
        if time.wall_ms <= now_ms.saturating_add(AHEAD_MS) {
            clock.observe(time, now_ms);
        }
        (seq, prev) = (number + 1, Some(id));
    }
    let event = Event::new(clock.now(now_ms), seq, prev, payload).expect("the payloads here are valid events");
    Signed::sign(event, keys).expect("the device is the key's")
}

/// Founds a catalogue.
pub fn found(keys: &HybridKeys, recovery: &HybridVerifyingKey, name: &str, now_ms: u64) -> Signed {
    let founding = Founding {
        kind: Founding::KIND.into(),
        v: VERSION,
        list_kind: "catalogue".into(),
        name: name.into(),
        key: Bytes(keys.verifying().0.clone()),
        recovery: recovery.id(),
        log: None,
    };
    sign(keys, None, &founding, now_ms)
}

/// Changes the key of a list after the time `after`: signed with the recovery key and, if it is still there, with the
/// key of that time. `last` is the last state of that key; none if it signed none.
pub fn change_key(
    list: Sha256Hash,
    after: &Epoch,
    recovery: &HybridKeys,
    current: Option<&HybridKeys>,
    (new, new_recovery): (&HybridVerifyingKey, &HybridVerifyingKey),
    last: Option<Sha256Hash>,
    now_ms: u64,
) -> Signed {
    let mut change = KeyChange {
        kind: KeyChange::KIND.into(),
        v: VERSION,
        list,
        after: after.id,
        key: Bytes(new.0.clone()),
        recovery: new_recovery.id(),
        last: last.or(after.last).unwrap_or(list),
        signer: Bytes(recovery.verifying().0.clone()),
        current: None,
    };
    change.current = current.map(|current| Bytes(current.sign(&change.statement())));
    sign(recovery, None, &change, now_ms)
}

/// A state with the bytes it names.
#[derive(Debug)]
pub struct Published {
    pub signed: Signed,
    pub head: Head,
    pub parts: Parts,
}

/// Signs the next state of a catalogue with `entries`, after `head`. `changed` and `since` are set here. `branches` are the
/// ends of other branches, with their numbers, if the state is to resolve a contradiction; `entries` has to have theirs.
pub fn publish(
    signer: &HybridKeys,
    keys: &Keys,
    founding: &Signed,
    head: Option<&Head>,
    branches: &[(Sha256Hash, u64)],
    mut entries: Catalogue,
    now_ms: u64,
) -> Published {
    let number =
        branches.iter().map(|(_, number)| *number).chain(head.map(|head| head.state.number)).max().unwrap_or(0) + 1;
    let resumes = head.filter(|_| !branches.is_empty());
    let resumes = resumes.map(|head| [head.id].into_iter().chain(branches.iter().map(|(id, _)| *id)).collect());
    entries.renew(number, head.map(|head| &head.entries));
    let parts = entries.to_parts();
    let shelves = entries.shelves();
    let state = State {
        kind: State::KIND.into(),
        v: VERSION,
        list: keys.list(),
        number,
        previous: head.map_or(keys.list(), |head| head.id),
        earlier: head.and_then(Head::hundred),
        keys: (keys.newest().id != keys.list()).then(|| keys.newest().id),
        count: entries.entries.len() as u64,
        parts: parts.parts.len() as u64,
        index: Sha256Hash::of(&parts.index),
        shelves,
        resumes,
    };
    let own = |signed: &Signed| *signed.key() == signer.verifying().id();
    let last = head.map(|head| &head.signed).filter(|s| own(s)).or(Some(founding).filter(|s| head.is_none() && own(s)));
    let chain = last.map(|signed| (&signed.event().time, signed.event().seq, signed.id()));
    let signed = sign(signer, chain, &state, now_ms);
    let head = Head { id: signed.id(), signed: signed.clone(), state, entries };
    Published { signed, head, parts }
}
