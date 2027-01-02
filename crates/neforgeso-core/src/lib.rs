// SPDX-License-Identifier: AGPL-3.0-or-later
//! The protocol of neforgeso (`docs/protocol.md`) without files and network: what a work is ([`work`]), what stands in a
//! catalogue ([`catalogue`]), the signed objects of a list ([`list`]), its keys ([`keys`]), and the rules for taking over
//! what others say ([`follow`]). Whoever brings the bytes – a disk, a stick, later a node – is a [`Source`].

pub mod catalogue;
pub mod follow;
pub mod keys;
pub mod list;
mod listed;
pub mod work;

use kernoid_core::Sha256Hash;
use kernoid_crypt::Domain;
use serde::{Deserialize, Deserializer};

/// What every signature and every key derived from a seed is bound to. Changing it voids them all.
pub const DOMAIN: Domain = Domain { label: "neforgeso/crypt", scheme: "neforgeso" };

/// The version of the protocol these objects are of.
pub const VERSION: u64 = 0;

/// The largest signed object that is read (protocol, 11).
pub const SIGNED_MOST: usize = 64 << 10;
/// The largest part or index of a list that is read (protocol, 11).
pub const PART_MOST: usize = 16 << 20;

/// A member that may be missing. If it is there, it has to be of its type: `null` is not the same as missing.
pub(crate) fn there<'de, D: Deserializer<'de>, T: Deserialize<'de>>(from: D) -> Result<Option<T>, D::Error> {
    T::deserialize(from).map(Some)
}

/// Where objects come from. What it gives is checked here, never believed.
pub trait Source {
    /// The signed object with this id, as JSON; none if it is not there.
    fn signed(&self, id: &Sha256Hash) -> Result<Option<Vec<u8>>, String>;
    /// The bytes with this hash; none if they are not there.
    fn bytes(&self, hash: &Sha256Hash) -> Result<Option<Vec<u8>>, String>;
}
