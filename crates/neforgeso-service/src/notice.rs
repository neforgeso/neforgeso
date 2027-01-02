// SPDX-License-Identifier: AGPL-3.0-or-later
//! What readers and the keeper of a catalogue should know about it, in words.

/// Something about a catalogue that is not as usual.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notice {
    /// Two versions of it, both signed, contradict each other.
    Versions,
    /// A newer state breaks a rule. It counts all the same, until another one repairs it.
    Faulty,
    /// Another version is known, but something of it is missing or damaged, so that the two cannot be compared.
    Unclear,
    /// A version that was joined turned out to have works that are not here.
    Lacking,
    /// Two changes of its key contradict each other.
    Keys,
    /// Versions were joined, and nobody had the entries of one of them.
    Unchecked,
    /// The recovery key signed another change of key, which does not count.
    KeyNotFollowed,
}

impl Notice {
    /// Whether nothing newer is taken over while this lasts.
    pub fn stands_still(self) -> bool {
        !matches!(self, Notice::Unchecked | Notice::KeyNotFollowed)
    }

    /// What is the matter and what can be done: by the keeper, if the catalogue is the `own` one, else by a reader.
    pub fn words(self, own: bool) -> String {
        let what = match self {
            Notice::Versions => "There are two versions of this catalogue, both signed.",
            Notice::Faulty => "There is a newer state of this catalogue, but it breaks a rule and was not taken over.",
            Notice::Unclear => {
                "There is another version of this catalogue, but parts of it are missing or damaged here. So nobody can tell \
                 whether the two contradict each other."
            }
            Notice::Lacking => {
                "Two versions of this catalogue were joined, but works of one of them were left out. That showed only later."
            }
            Notice::Keys => "The key of this catalogue was changed twice, and the two changes contradict each other.",
            Notice::Unchecked => {
                "Two versions of this catalogue were joined, but nobody had the list of works of one of them. So works may be \
                 missing. Once a copy has that list, `nefo follow` compares it."
            }
            Notice::KeyNotFollowed => {
                "Somebody with a recovery code of this catalogue signed another change of its key. It does not count, and \
                 the catalogue goes on without it."
            }
        };
        let then = match (self, own) {
            (Notice::Unchecked, _) => return what.into(),
            (Notice::KeyNotFollowed, true) => {
                "If that was not you, somebody else has a recovery code of yours. Unless you have changed the key since, do \
                 it now: `nefo key change`."
            }
            (Notice::KeyNotFollowed, false) => "Whoever keeps it should know.",
            (Notice::Versions, true) => "`nefo publish` says how to settle that.",
            (Notice::Faulty, true) => "`nefo publish --resolve` makes a state that repairs it.",
            (Notice::Unclear, true) => "`nefo follow` with a copy that has all of it helps.",
            (Notice::Lacking, true) => "`nefo publish` adds them.",
            (Notice::Keys, true) => "`nefo key change` with your recovery code beats changes made without the old key.",
            (Notice::Unclear, false) => {
                "Until `nefo follow` finds a copy that has all of it, nothing newer is taken over. What was here before is \
                 here still."
            }
            (_, false) => {
                "Until whoever keeps it has settled that, nothing newer is taken over. What was here before is here still."
            }
        };
        format!("{what} {then}")
    }
}
