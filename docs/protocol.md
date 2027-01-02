---
title: The protocol between nodes
nav_order: 2
---

# The protocol between nodes

**Draft 0.18, 2027-01-02.** A proposal, to be discussed. A first program speaks the part that needs no network, and everything in it may change. Decided are
pledges for whole shelves, silent nodes, and, from the first version on, Tor, direct ways through routers and private networks. Three independent reviews attacked earlier drafts, the last one the program as well, and a small simulation played section 6 with a hundred nodes; what they found is worked in
here. What is not settled is marked **OPEN**. The principles are in
[the design](design.md), section 1; why there is such a library at all is in the [whitepaper](https://github.com/neforgeso/whitepaper).

The key words MUST, MUST NOT, SHOULD and MAY are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only
when, they appear in all capitals.

## 1. In short

Nodes exchange three things:

- **Bytes under their hash:** works, their files, and the parts of lists. They never change, and whoever receives them can check
  them alone.
- **States:** small signed statements that say what a list looks like now.
- **The log:** a public list to which entries can only be added, for the few things that need an order.

There are six messages that ask – `hello`, `states`, `changes`, `get`, `prove`, `log` – and four for finding a way, `register`, `connect`, `address` and `direct`.
No message puts a work on somebody else's node, none deletes anything there, and none searches for a title.

| Term | Meaning |
|---|---|
| **Work** | a package of files that never changes, named by the hash of its manifest |
| **List** | entries kept by the holder of a key: a catalogue, the holdings of a node, the nodes of an operator, or known operators |
| **State** | what a list contains at one point, signed |
| **Shelf** | a mixed part of a catalogue, chosen by hash and not by content |
| **Pledge** | an entry in a node's holdings: "I keep this shelf" |
| **Operator** | the person or institution behind one or more nodes, with a key of its own |
| **Open node** | publishes its pledges and answers others; its copies count |
| **Silent node** | publishes nothing and accepts no connections; its copies do not count |
| **Road** | a way messages travel: Tor, HTTPS, peer-to-peer (directly, through a router, through a gateway or in a private network), a folder |

## 2. Basics

- **Text** is JSON in its canonical form (RFC 8785), so that the same content always has the same bytes. Text that is not in this form, or names a member twice, MUST be refused –
  otherwise two programs could read different things under one hash.
- **Hashes** are SHA-256, written `sha256:` and 64 lowercase hex digits.
- **Keys** are kernoid's hybrid keys: Ed25519 and ML-DSA-65 together, and both signatures MUST hold. A key's id is the hash of its
  bytes. A key takes 1,984 bytes, a signature 3,373.
- **Signed objects** are signed events of kernoid (KPR 0013) in the domain named below. The members `type`, `time`, `seq` and `prev` belong to every event; `kind` and everything else named
  in this document stands beside them. A signed object is named by the id of its event and fetched under that id. Section 2.1 says byte by byte what is signed.
- **The id does not cover the signature.** So whoever takes over a signed object MUST check its signature, not only its id. If two copies have the same id and only one has a
  valid signature, that one is kept and the other replaced. An object of a known key whose signature is not valid is **damage**: it is fetched again, and is never a reason to go back
  to an older state.
- **The domain** is what kernoid calls the pair of a label, `neforgeso/crypt`, and a scheme, `neforgeso`. The label goes into every signature, also into those made directly, and into the keys
  derived from a seed. So a signature made here is valid in no other program. If the label changed, all keys and signatures would be void. The scheme is not used by this protocol.
- **One key, one list.** As events, a list's key signs nothing but that list's founding record, states and changes of key. A node's holdings are signed with the node's own
  key.
- **The id of a node** is the id of its list of holdings (section 4.1), the id of an operator that of its list of nodes. Both stay the same when a key changes.
- **Hashes over several values** are taken over the canonical JSON of an array that begins with a label, for example `["neforgeso shelf v0", "sha256:…", "text", "0110100111"]`. So
  there is only one way to put the values together.
- **Answers and connections** are signed directly, each with a label of its own (`neforgeso answer v0`, `neforgeso connection v0`, `neforgeso key v0`), never as
  events.
- **Clocks.** Times are UTC. A node MUST refuse to take a state dated more than one day ahead of its own clock, and stays where it is. That holds for the state it would stand at, not for those before it: a later state with a right date repairs
  the fault. A time that lies before that of the state before is no reason to refuse. Apart from that, order comes from numbers, not from times. Of the members `seq` and `prev` of an event only the form is checked (section 2.1).
- **Unknown members** of a signed object MUST be kept as they are, because the signature covers them, and MUST NOT change what a
  reader does.
- **Wrong values.** What a rule calculates with has to be right, or the state is refused; what only describes is kept and shown as it is. Section 4.6 says which is which for entries. A member of the wrong type is a wrong value, and so is `null` where a member could simply be missing. Every number is a whole
  one from 0 to 2^53 − 1, also in members the reader does not know. A signed object with another number is not one of this protocol, like one that is not in canonical form: the reader stays where it is, also where section 4.3 would otherwise speak of a fault. In an index or a part such a number is a wrong value, and a manifest with one is damaged.
- **`v`** is 0 in everything this document describes. Any other value, whatever its type, is no fault of the keeper: the reader stays where it is and says that it takes a newer program. If `v` is missing, the object has not the form described here. What the members that are calculated with may be changes only with a new `v`.

A catalogue entry takes about 400 bytes, a hybrid signature 4,500 as text. That is why whole lists are signed, never single entries.

### 2.1 What is signed, byte by byte

`+` puts bytes one after the other, `0x00` is one zero byte, and words in quotation marks are their ASCII bytes.

**A key** is the 32 bytes of an Ed25519 key followed by the 1,952 bytes of an ML-DSA-65 key. **A signature** is the 64 bytes of Ed25519 followed by the 3,309 of ML-DSA-65. In JSON both are
base64url without padding. The id of a key is SHA-256 over its 1,984 bytes.

**To sign a message**, both halves sign the same bytes:

```
signed bytes = "neforgeso/crypt hybrid signature v1" + 0x00 + message
Ed25519      = RFC 8032, Ed25519 (not Ed25519ph or Ed25519ctx), over the signed bytes
ML-DSA-65    = FIPS 204, pure (not HashML-DSA), over the signed bytes, with the context string "neforgeso/crypt"
```

Whoever checks the Ed25519 half MUST use the equation without the cofactor and refuse a key or an `R` of small order; otherwise two programs could judge one signature differently.

**The message** depends on what is signed:

| What | Message |
|---|---|
| a signed object | `"kernoid signed event v1" + 0x00 + event` |
| `current` in a change of key (section 4.5) | `"neforgeso key v0" + 0x00 + statement` |
| an answer, a connection | `"neforgeso answer v0"` or `"neforgeso connection v0"`, then `0x00`. **OPEN:** the exact bytes after it; no program makes these signatures yet |

- `event` is the canonical JSON of the whole member `event` of the signed object, with `type`, `time`, `seq`, `prev` and members the reader does not know.
- `statement` is the canonical JSON of an object with exactly these eight members of the change: `kind`, `v`, `list`, `after`, `key`, `recovery`, `last`, `signer`. Any other member is not covered by `current`, only by the
  signature of the recovery key.

**A signed object** has exactly four members, and one with others MUST be refused, as no signature covers them. This is the first state of the list in the test vectors, with its signature shortened:

```json
{
  "type": "signed",
  "key": "sha256:a85087e456bdf74dcd431c7026107cc965c403d724084e2ee61dc83582122026",
  "sig": "5l25kP5-C5om…",
  "event": {
    "type": "event",
    "kind": "neforgeso_state",
    "time": {
      "wall_ms": 1800000000000,
      "counter": 1,
      "device": "a85087e456bdf74dcd431c7026107cc965c403d724084e2ee61dc83582122026"
    },
    "seq": 2,
    "prev": "sha256:5b20d3407d648c8b8d343a42090c0e167317a860828cc0e8229fbd3e7242b333",
    "v": 0,
    "list": "sha256:5b20d3407d648c8b8d343a42090c0e167317a860828cc0e8229fbd3e7242b333",
    "number": 1,
    "previous": "sha256:5b20d3407d648c8b8d343a42090c0e167317a860828cc0e8229fbd3e7242b333",
    "count": 2,
    "parts": 1,
    "index": "sha256:a6f0159fa3a303b563ea1c15bb1affa41f482be5159ae7ca01c218ffe6ae9755",
    "shelves": {"large": 0, "text": 0}
  }
}
```

- `key` is the id of the key that signed. The key itself is in the founding record or in a change of key.
- **The id** is SHA-256 over the canonical JSON of `event`, 567 bytes here: `sha256:b0e664dfc321f3cac1e000bed3c2fc4b7860a2f259e35290f29aafd041923582`. Neither `key` nor `sig` is in it.
- `time` has exactly three members. `wall_ms` counts milliseconds since 1970-01-01 UTC, `counter` orders what was signed in the same millisecond, and `device` MUST be the 64 digits of `key`.
- `seq` is a whole number from 1, and `prev` a hash or `null`. Both MUST be there in this form, and so MUST `type` and `time`; otherwise it is no event: the reader stays where it is, as with damage. The values of `seq` and `prev` are compared with nothing.
- The examples in section 4 leave out `type`, `time`, `seq`, `prev` and the signature.

Whole signed objects, and what a reader does with them in 102 cases, are in
[`vectors.json`](https://github.com/neforgeso/neforgeso/blob/main/crates/neforgeso-core/tests/vectors.json).

## 3. Works

### 3.1 The manifest

```json
{
  "type": "neforgeso_work",
  "v": 0,
  "files": [
    {
      "path": "faust.epub",
      "media": "application/epub+zip",
      "size": 190000,
      "sha256": "sha256:…",
      "tree": "sha256:…"
    }
  ],
  "previous": "sha256:…"
}
```

- The **name of the work** is the hash of the manifest's bytes.
- `sha256` is the hash of the whole file; under it `kernoid-blob` stores it.
- `tree` is the root of a Merkle tree as in RFC 9162 over the file in chunks of 256 KiB; the last one may be shorter. It allows a
  single chunk to be checked without the rest.
- A file of 0 bytes has no chunk; its `tree` is the hash of nothing, as RFC 9162 says for an empty tree.
- `previous`, if there is one, names the work this one corrects. The older one stays.
- A node MUST check size and both hashes of every file. It stops fetching when a file is longer than announced. A work that fails is treated
  like one that cannot be found (section 4.6, `missing`).
- Before it hands on a chunk or uses it for `prove`, a node MUST check it against `tree`. So damage is noticed when it is read.
- `media` names the format: `application/epub+zip`, `application/pdf` for PDF/A, or a text format such as `text/plain`, `text/markdown` or `application/json`. Everything textual is plain text in UTF-8. The reader formats only Markdown and shows all others as
  they are written; it runs nothing and loads nothing.
- A manifest carries no title and no author. Those are in the catalogues, where they can be corrected.

### 3.2 Paths

A path is relative, uses `/`, and is in Unicode NFC. None of its parts, which `/` separates, may be empty, `.` or `..`; a name such as `a..b.txt` is allowed. It MUST NOT contain a backslash or control characters,
nor start with `/`. Two paths that differ only in upper and lower case are refused, because some file systems cannot tell them
apart; compared are the lowercase forms of Unicode's default conversion (`toLowercase`). A file cannot also be the folder of another. **OPEN:** which version of Unicode; until then, characters newer than Unicode 15 SHOULD be avoided.

## 4. Lists and states

There are four kinds of lists: `catalogue`, `holdings`, `operator` and `operators`. They are built alike.

### 4.1 The founding record

A list begins with a signed object of the kind `neforgeso_list`:

```json
{
  "kind": "neforgeso_list",
  "v": 0,
  "list_kind": "catalogue",
  "name": "Example Library",
  "key": "…1,984 bytes, base64url…",
  "recovery": "sha256:…",
  "log": "log.example.org",
  "from": {"list": "sha256:…", "state": "sha256:…"}
}
```

- Its id is the **list's id**. It stays the same when the key changes.
- `key` is the **whole key**, not only its id. So whoever has the founding record can check everything that follows, also from a stick.
- `recovery` is the id of a second key, kept offline (section 4.5).
- `log`, if present, makes the list an **official** one: its states are entered in this log (section 9).
- `from`, if present, says that this catalogue continues another one from a certain state (section 4.7).

### 4.2 Parts

Each entry has a sort key, a hash:

| List | Sort key of an entry |
|---|---|
| `catalogue` | the name of the work |
| `holdings`, a pledge | the hash of `["neforgeso shelf v0", catalogue, class, shelf]` |
| `holdings`, a sponsored work | the hash of `["neforgeso sponsor v0", catalogue, work]` |
| `operator` | the id of the node |
| `operators` | the id of the operator |

The entries are ordered by it and divided into 1, 2, 4, 8 … parts by its first bits; the state says how many. A part is a JSON array of entries and SHOULD stay
below 1 MiB, and MUST NOT have more than 16. An entry stands in its part once, in order, and in no other part. The **index** is the JSON array of the hashes of all parts. Parts and index are bytes under their hash, fetched with `get`.

### 4.3 The state

A signed object of the kind `neforgeso_state`:

```json
{
  "kind": "neforgeso_state",
  "v": 0,
  "list": "sha256:…",
  "number": 342,
  "previous": "sha256:…",
  "earlier": "sha256:…",
  "keys": "sha256:…",
  "count": 1000,
  "parts": 1,
  "index": "sha256:…"
}
```

- `previous` is the id of the state before, and `number` MUST be exactly one higher, except in a state with `resumes` (section 4.4). The first state has number 1 and names the founding record.
- `earlier` is the id of the last state before this one whose number is divisible by 100, if there is one – here number 300. With it, a reader who was away for long need not fetch one state after the other: it follows `earlier` down and fetches the states of several hundreds at the same time. It MUST be the state that `previous` leads to at that number.
- `keys` is the id of the newest change of key. After a change every state MUST have it, before the first one none.
- **Following.** A reader takes a state only if `previous` leads back to the last state it took, or to the founding record if it has taken none, and only when it has every state between, and every state that the ends in `resumes` of one of these, or of the state itself, lead to by `previous` or `resumes`. For that, it fetches them with `get`; each takes about 5 KB. `earlier` leads past none of them:
  one of those between can carry `resumes`, and then the state to be taken has to have the works of the branches named there (section 4.4); and after a change of key whoever goes back needs them all. If one is missing, the reader stays where it is and fetches it. Section 4.4 says when whoever goes back does without an end.
  **Each offer is judged by itself.** Whoever cannot reach state 480, because 250 is missing, may still take 249 if somebody offers it, and says that a newer one is known that it cannot reach. How many such offers it keeps in mind is up to the reader, at most 100. So it makes no difference in which order the two are offered.
- **A fault of the chain** is everything that an event of this version (section 2) alone shows to be wrong: a state that has not the form described here – also if `parts` is no power of two or above the limit (section 11) –, a wrong `number`, `previous`, `earlier`, `keys` or `resumes`, or keys in the wrong order. Everybody who has what the state leads to sees it alike. So a state with one does not count, nor does any that leads back through it, and it makes no contradiction. The keeper signs a right one in its place, with the same number.
  An `earlier` in a state with a number up to 100 is always a fault, because no state before it can have such a number. In any other it is checked by whoever has the states that `previous` leads to, down to the first whose number is divisible by 100, or to the founding record if there is none. Who lacks one of these takes no fault from `earlier`, even if it looks wrong.
  Whoever sees two states with the same `previous`, but lacks that one or one before it, fetches what is missing before it speaks of a contradiction. Until then it takes neither, keeps both, and says that it cannot tell yet.
- **A fault of the content** is everything else that breaks a rule and shows only in index and parts: a `count`, `parts` or `shelves` that do not fit them, entries that are gone or wrong (section 4.6). The state counts, but nobody takes it. A reader compares a new state only with the last one it **took**, not with those it skipped or refused.
- **Going back to a good one.** If the newest state has a fault, the reader takes the newest one before it that has none and comes after the last one it took; without such a one it stays where it is. It always says that there is a newer one with a fault. So one slip of the keeper does not shut out those who come new.
  "Before" is what `previous` leads to, also if `previous` itself is wrong.
  If the newest state is void because of a change of key (section 4.5), whether it also has a fault or not, or `previous` leads from it to such a state before it leads to a good one, the newest good one is looked for from the `last` of the newest change that counts back; if no change counts, the reader stays where it is. And if the faulty state carries `resumes`, whether chain or content is at fault, a reader who took a state before does not simply go back into one of the branches it names: that would be
  a new entry from a branch (section 4.4). A state can be taken only if each of these ends, and of those of every other branch the reader knows, leads to it by `previous`, is settled by it or is answered by another end as in section 4.4, also while the contradiction lasts. An end with a fault of the chain stands for the branches that section 4.4 names for it; other ends that do not count are left out, and so is what the state the reader took leads to by `previous`, because that is no branch. Whoever has nothing yet takes one branch, as always.
  **Nobody goes back for anything else.** When something is missing or damaged, a signature is not valid, or the key that signed is none of this list – neither its first one nor that of a change of key that a recovery key of this list signed (section 4.5) –, the reader stays where it is and fetches it again; otherwise one damaged file would pass an old state off as the newest. An index or a part larger than the limits (section 11) cannot be told from damage, because nobody fetches it to the end. The same holds for a state that counts and is dated ahead, whatever its content: otherwise a thief could put the states
  of the next months on one stick, and a change of key would become final by it (section 4.5).
  But what shows without the object that is missing, damaged or signed with such a key holds: a state that is void, or has a fault whatever the missing one says, is passed over like any other. A reader who took a state before stays all the same if the ends that such a faulty state names cannot be judged, except those that are void (section 4.4); whoever has nothing yet does not need them.
- **Repairing.** The keeper repairs a fault of the content in a later state, for example by putting a missing entry back. Every entry and every right the fault touched gets the number of the repairing state as `changed` or `since`. So those who
  refused the faulty state and those who took it as their first one can both go on.
- **A fault is shown.** Whether a state breaks a rule can depend on where a reader stood. So whoever refuses a state for a broken rule keeps it, and the last one it took, each with index and parts, tells its operator and hands both on.
  Whoever gets them checks the same and treats the list as standing still until the repair, as in section 4.4. **OPEN:** how a refused state is handed on; neither a folder nor `states` has a place for it yet.
- **How often.** A reader takes at most one state a day of a list of holdings, and 24 a day of any other. If there are more, it takes the newest and skips the rest.
- **How long: signed states.** As long as a node follows a list, of whatever kind, it drops none of its signed states, neither those it took nor those of a branch nor those it skipped or refused, except above the limit and after a shortening (both below). It copies along what its newest state, a branch or a change of key leads to, by `previous` or `resumes`: nowhere does that get a gap.
- **How many.** A state leads to at most 10,000 states by `previous` and `resumes`, itself counted and each only once; those the reader does not have are not counted. One that leads to more, or has a higher number, is **as if nobody had it**, whatever else is wrong with it: it is not taken, not kept and not handed on, it makes no contradiction, and nobody looks for an older one from there, but stays and says so. Whoever fetches the states stops after 10,000. At the usual 5 KB a state, a keeper, or a thief with the key, can so burden nobody with more than about 53 MB a list. **OPEN:** a smaller limit for the size of a state; with the 64 KiB allowed it could be 655 MB. A state that a reader took stays taken, also if one turns up later that was missing when it was counted.
  Of the branches of a contradiction that lasts, a node keeps and fetches together at most 10,000 states that its own state does not lead to. Of an end that does not fit any more, only the end itself is kept, without what it leads to. **It holds back the reader who has found that it counts** and contradicts the others, until a state settles it or a change of key makes it void. Somebody who is only handed the end, and lacks what it leads to, cannot judge it, and passes it over like any such end in `branches` (section 4.4). Otherwise the reader would go on with the other branch, and which one that is would depend on which it heard of first.
  A branch that has reached the limit cannot be joined, because the state that joins it would be one too many. Only a change of key ends that, and whoever has lost the recovery key begins a new list.
  One state a day is enough for 27 years, 24 a day only for 14 months: whoever publishes automatically has to collect. The keeper's software warns from 9,000 states on, and signs none above the limit.
- **Shortening a list.** A list that has grown long, also a full one, is shortened by a planned change of key (section 4.5) whose `last` is an early state, such as the first one of its key. The next state then goes on from there and contains all works again. All states between are void, and whoever comes new needs none of them. The id of the list stays, and its readers go along by themselves. What to mind:
  - Everybody who goes back to that early state needs its index and parts. So nobody drops those of the first state of a key (below).
  - **No change can go back behind the `last` of the one before.** So whoever changes the key for any reason when the list has more than 1,000 states names an early state as `last` as well, and shortens it with the same change. The software does that by itself. Else a change at state 10,000 would end the list for good.
  - Every work has to be in the next state again, with its number as `changed`. The software notes them before it changes the key, and hands on the change together with that state: without it, readers would have only the works of the early one. A reader who hears of the change alone SHOULD go on showing what it had, and drops no work, until the state is there.
  - **A shortening must not hide that a book is gone.** Whoever followed the list compares the works of the last state it took with the first one of the new key. If one is missing, it says so until the work is back or its operator has confirmed that it may go, such as an invention of a thief, keeps that last state with index and parts, and hands it on. The keeper's software signs no state after a shortening that lacks a work.
  - Pledges stay for those who followed the list before (section 4.6). A number in an old `up_to` says nothing about the states after the change, although it is higher than theirs. Whoever comes new does not know the state in their `up_to`, and counts them only once the operators have renewed them with a new `up_to`. They SHOULD do so as soon as they have taken the new state. Until it has that one, which can take a day longer (one state of holdings a day), somebody new sees too few copies and asks the holders (section 4.6) before it copies anything.
  - **OPEN:** this was tried with folders and pledges, not with the log. Its entries stay in the log, and everybody who reads the log still goes through them.
  - Once the change is final, void states that it leaves out MAY be dropped, except the newest one the node took.
- **How long: index and parts.** Those of an old state MAY be dropped 90 days after the node took a later one, since a theft may be noticed late. Never dropped are those of
  - the first state of each key, a state that a change of key names in `last` (section 4.5), that `resumes` names, or that `from` names,
  - the last state that branches of a contradiction share, and **the end of every branch as long as the contradiction lasts, or as long as the node keeps that end in mind** (section 4.4): otherwise a keeper could wait until nobody has the entries of a branch any more, and then leave out a book that stood only there,
  - the last state the node took, and of those it refused after that the first and the newest, until the repair. A thief could sign any number of others.

  Whoever goes back to one of these, or checks what came of it, needs its entries. They are copied along with the newest ones, and so are those of the state before the newest; for a refused state there is no place yet.
- If the entries of a state a reader has to go back to cannot be had, it stays where it is, takes nothing new, and says so.
- Everybody who follows a list MAY hand on its states and parts. It does not matter who brings them.

**How old is it?** Somebody may keep showing an old state. For an official list, a reader looks at the newest state of the log it can get: the signatures of the witnesses carry a time. If that is more than
seven days old, the software warns. For other lists it shows the age of the state and asks a second node of another operator. On a stick there is a note instead of a warning; old is normal there.

### 4.4 Contradictions

Two different states that name the same `previous`, or two branches of which neither leads to the other, are a **contradiction**. It
comes from a restored backup, a thief, or a keeper who shows different people different things. States that do not count (section 4.5) make none. Whoever sees one keeps both branches, and index and parts of their ends and of the last state they share, and hands them
on.

While it lasts:

- **The reader takes nothing that stands in one branch alone.** It stays at the state it took, also if its own branch goes on. Only if the branches part later than that does it go on, to the newest good state that all of them lead to by `previous`: nobody disputes that one. `resumes` does not count here, because two resolutions can join the same branches and each go on from another. So it makes no difference in which order it hears of them, if it knew of the contradiction before it took a state of any.
  A branch whose newest state has a fault of the chain ends with the newest one before it that counts. A state with a fault of the content is the end of its own branch. But if one of the faulty states after the one this reader would take carries `resumes`, whether chain or content is at fault, each end whose id is an element of that list and that counts is the end of a branch, too (a `resumes` that is no list names none), and one with a fault of the chain stands for the branches this paragraph names for it. A faulty state that is void names none, and an end that is void is no branch, whatever is missing behind it. So it makes no difference whether a folder names such a state in `state` or in `branches`, as long as the state, its content and the ends can be had. If something is missing, the reader stays if `state` names it (section 4.3). In `branches` only what is missing is passed over: if it cannot be told whether a state there counts, because something it leads to is missing, damaged or signed with a key that is none of this list, the newest state before it of which that can be told is the end of the branch, and the ends that it, and every state between the two that a key of this list signed, has in `resumes` are ends like those of a faulty one. If a state there counts, but its index or parts are missing, it stays the end of its own branch, and the ends in its `resumes` are ends, too; it answers none. If `state` names such a state, the reader stays, but keeps the same ends in mind.
  **An end answers another** if it leads to that one by `previous` or `resumes`, or settles it as described below, has every work of it as far as its entries can be had, and has no fault of the content for this reader. An end that is answered does not hold back a state that the answering one leads to by `previous`. An end that the state to be taken leads to by `previous` holds it back only if that state lacks a work of it. If one end answers all others, with the newest state that counts of the folder's `state` among them, nothing is in dispute between them: then every state that this end leads to, also by `resumes`, or settles can be taken by whoever does not stand on another branch.
  A resolution with a fault of the content answers no end. So it is a contradiction to the branches it was to join, except to what it leads to by `previous`.
  Faulty states can name faulty ones, and so on. A reader follows at most 100 ends out of `resumes` for one folder (section 11); which ones, if there are more, is up to the reader. What the reader knows of them it keeps in mind: the contradiction lasts, even if all ends lead to the state it stands at.
- **Entries whose work the other branch lacks are disputed.** They are shown as such, and their files are kept. Pledges made go on covering them, no new one counts them. If the entries of the other branch cannot be had, all those are disputed whose `changed` is higher than the number of the last state
  both share.
- **What both branches contain** – the same work – stays valid. A pledge that stands in both goes on counting as long as the checks succeed (section 6). So nobody can
  switch a node or a catalogue off by a second signature. If the two say different things about a work, the own branch holds, but of `changed` and `since` the higher number, and a right is cleared only if both say so.
- Whoever has nothing of the list yet takes one branch, as from any other source, and then knows of the contradiction as above.

**The keeper resolves it** with a state that carries `"resumes": ["sha256:…", "sha256:…"]`. This works for every list, with or without a log.

- It names the ends of all branches the keeper knows, at least two, at most 100, and none twice. A keeper who knows more joins them in several states, each going on from the one before; readers then go by the last one, which leads to all. `previous` is the one of them it goes on from. Each has to count, going by the changes of key up to that of the state itself: a later change that makes the end void does not matter here. Those other than `previous` are signed with the same key as this state, because branches of an older key are void. An end other than `previous` that is signed with the key of a change that does not count, or with a key that is none of this list, does not count either, so `resumes` is wrong; if the key is none of this list and the state is `previous` or one behind an end, the reader stays where it is (section 4.3). Which key signed is told by `time.device`, because the id of the event covers it and not `key`: if the two differ, the object is damaged (section 2.1), and nobody goes back for it.
- Its `number` is one higher than the highest of the ends. `earlier` follows `previous` alone, as always.
- **Nothing gets lost by it.** It MUST contain every work that stands in any of the branches it names; otherwise it is refused. Titles, rights and the rest are the keeper's to choose. Entries nobody wants are marked `removed`.
  Without this rule, a keeper – or whoever forces them, or a thief – could branch off early and so remove a book from every catalogue.
- **What comes from another branch is new.** An entry that is not in `previous`, or has another `changed` or `class` there, MUST have the number of this state as `changed`, and a right that was not cleared there, or has another `since`, as `since`; otherwise the state is refused. Else a pledge that covers "everything up to 5" on one branch would seem to cover a book that stood in
  state 4 of the other, and a copy would be counted that does not exist.
- **Whoever skipped it checks the same with the later state they take:** all works of the named ends are in it, and what was not in `previous`, or has another `changed`, `class` or `since` there, has the number of the state with `resumes` or a higher one.
- **Whoever stands on another branch, or knows one,** also compares the works of the state they stand at, or know as its end, with the new one. That an end leads to it is not enough: a state between could have dropped a work, and nobody would notice.
- **Ends whose entries cannot be had**, or only in part, though their signed states are there, are not checked, whether the state names them or not. If it is `previous`, what is new or changed is not compared either. The reader says so, takes the state and keeps the end in mind. Otherwise a thief could prevent every resolution with one signed state without content.
  With everything it gets of the list later, it looks for these entries by itself. Once it has them, it compares them with the state it stands at. If every work is there, the end is done with. If one is missing, the list stands still for this reader as with a branch the state does not name, until a state has every work of that end; but nothing becomes disputed by it, because the keeper has joined that branch. Only the works are compared then, not the numbers. Whoever has not taken the state with `resumes` yet and has these entries refuses it, also for a wrong `changed` or `since`, and every one after it until the repair.
  An end whose index and parts can be had, but **make no list**, has nothing to compare: nobody ever took it. They make none if `count`, `parts`, the order or the place of an entry is wrong, or if a rule that needs no other state refuses an entry (sections 2, 4.6 and 11). A number in `changed` or `since` that breaks a rule, an entry that is gone and a wrong `shelves` do not matter here: such an end is compared like any other. Once a state names or settles an end without a list, it is not kept in mind. As long as the contradiction lasts it is, and entries are disputed as if its own could not be had. If the state with `resumes` goes on from such an end, the newest state before it that makes a list takes the place of `previous` in the rule on what is new.
  The keeper does the same and puts what was missing into the next state; that needs no `resumes`, because the end was joined before.
- **A reader keeps at most 100 ends of a list in mind.** As long as there is room, all are kept, also an earlier end of the same branch: a state between could have dropped a work. If there is no room for another, first those go that are settled by now, or that a later end leads to. Those of a contradiction that lasts come before those whose entries could not be had: for one of the former, the one of the latter that was added last is given up. Apart from that, those already there stay, and a further one is not kept; which one, if several come at once, is up to the reader. With 100 open branches the list stands still anyway, and a branch that was not kept counts again as soon as somebody names it.
- A keeper whose key was stolen changes the key first (section 4.5).

**A branch the state does not name.** The keeper may not have heard of all. A reader that knows such a branch, or stands on it, takes the state if it contains every work of that branch and has a higher number than its end, and if that branch has no resolution of its own. Otherwise the list goes on standing still for this reader, and it hands the branch
on (sections 5.2 and 8.1); the next state of the keeper can have what was lacking. Up to this end the branch is settled. If it goes on, that is a new contradiction.

A branch **has a resolution of its own** if its end is a state with `resumes`, or leads back to one by `previous`, to which the other branch does not lead by `previous` or `resumes`. Only a branch that has one settles another, and only one that has none is settled without being named. A later state of the settling branch does it as well as the one with `resumes`; the works and the number that count are those of the state to be taken. A resolution whose content is at fault counts as one, because the state counts (section 4.3). If both have one, that is a
contradiction like any other: the reader stays where it is, whatever works and numbers the two have, until the keeper names both ends in one `resumes`. Otherwise two resolutions of the same contradiction would overtake each other without end, and a reader would change sides each time without hearing of it.

**Going back.** After `resumes`, a reader on another branch goes back to the newest state of its own that the new one leads to by `previous`; after a change of key, to the state named in `last`.
If that state is not good, the newest good one before it takes its place, whether the reader took them or not. **Good** is a state that counts and that somebody would take who stands at the newest good state before it, or who has nothing if there is none. So if a state lost a work, neither it nor any later one is good until the work is there again. What is asked is only whether the state itself may be taken: other branches do not matter here.
Older states without entries do not stop this. One whose index and parts make no list, or cannot be had, is passed over, and the next one is compared with the good one before it. But if the entries of a state cannot be had that is newer than the newest good one, or if such a state is dated ahead (section 4.3), the reader stays where it is. It also stays if a state that `previous` leads to cannot be had itself: nobody can tell then what comes before it.
Whoever goes back needs only the states that `previous` leads to; an end that `resumes` names there, or a state behind it, may be missing. Then a state counts here unless a fault shows without that end, for example a wrong form of `resumes`, and it is good if nothing else speaks against it. Whoever then stands at the state with that `resumes`, or at a later one, does not need the end for what comes after, but keeps it in mind like one whose entries cannot be had: if it turns up with a work that the list lacks, everybody has to hear of it, also if a change of key made that end void. Only if the newest good state lies before it, the way on from there needs the end like any other (section 4.3).
**Whoever has nothing yet** does not go back, and needs these ends. There is one exception: if two changes of key contradict each other (section 4.5), it does without them, too, because there all readers have to end at the same state. Going back does not count against the number of states a day in section 4.3. From there the following holds:

- The rules of refusal compare the new state with this point only, whatever the reader had taken since.
- What a pledge covered stays covered (section 4.6), also if the state its `up_to` names is void now.
- The software names the entries that were there before and are gone now. Their works are kept.

So nobody who once took a thief's state is shut out for good, and the pledges stay.

The software shows contradictions of catalogues to their readers. How often one happens says something about its keeper.

### 4.5 Changing keys

A signed object of the kind `neforgeso_key`:

```json
{
  "kind": "neforgeso_key",
  "v": 0,
  "list": "sha256:…",
  "after": "sha256:…",
  "key": "…1,984 bytes, base64url…",
  "recovery": "sha256:…",
  "last": "sha256:…",
  "signer": "…1,984 bytes, base64url…",
  "current": "…3,373 bytes, base64url…"
}
```

- It is signed with the **recovery key**, which stands in `signer`; its id MUST be the one named before. The current key alone cannot change anything.
- `current` is a signature of the current key over the members shown here without `current` itself (section 2.1). With it the change is a **planned** one, without it an
  **emergency**. A change whose `current` is not valid does not count at all.
- `after` is the change before it, or the founding record. `last` is the last state that counts with the old key; if that key signed none, the same as in the change before, or the founding record.
- **Of the states of the old key, only `last` and those its `previous` leads to count.** All others are void, wherever they branch off, and are no contradiction. So whoever has stolen an old key cannot disturb the list with it any more.
- **`last` is a state of this list**, signed with its first key or that of a change that counts before this one, or the founding record. If it is shown to be anything else – the id leads to something that is no state, to one of another list, or to one that another key signed, which `time.device` tells –, the change does not count at all, as with a wrong `current`. If `last` cannot be had or is damaged, that cannot be told: the change counts, and the reader stays where it is.
  Readers check nothing else of it. A fault of its own, also a wrong form, or of a state behind it does not make the change void, and if it lies before the `last` of the change before, no state of the new key counts (section 4.3, keys in the wrong order). Both are for the keeper to avoid.
- The first state of the new key names `last` as `previous`.
- **If a change does not count**, the states signed with its key are void like those of an old key – whether it is beaten by the rules below, has a wrong `current` or `last`, or follows such a change. That holds only if it has the form shown here and the recovery key named before it signed it; anybody else's change says nothing about this list. A key that another change brings in rightly stays one. Whoever took such a state goes back as after any change of key (section 4.4).
- A new `recovery` key is named each time.
- **A key never comes back.** A change that names a key which spoke for this list before does not count: a state is assigned to its time by its key, and that would no longer be clear.

**If several changes follow the same `after`:**

1. Those that agree in `after`, `key`, `recovery` and `last` are one and the same, signed more than once. It is planned if one of them is. Each of their ids stands for it.
2. **A change becomes final for a reader** once the reader has taken, without having heard of another one that would beat or contradict it, a state that is signed with the new key or a later one and dated at least 90 days after the day
   the reader took the change. An older state proves nothing, however often it is seen: otherwise a thief who has only the recovery key could win with one old stick. An emergency that a planned change beats does not count as another one. From then on, another change is shown, but not followed. For an
   official list, a change that has stood in the log for 90 days without another one beside it is final for everybody. **OPEN:** how somebody who comes new can tell that, since entries carry no time and only the newest signatures of the witnesses are kept.
3. Otherwise a planned one beats every emergency. So whoever steals only one of the two keys is beaten by the keeper, who has both.
4. Two planned ones, or two emergencies without a planned one, are a contradiction: the list stands still, and what all of them let count stays valid. Every reader goes to the newest good state that the `last` of all these changes lead to: nobody disputes that one. Branches that a faulty state among them names in `resumes` do not matter here: each of the changes makes them void. If there is none, it begins anew, as after a change that lets no state count. That also holds for whoever stands on a later state of the old key, even if one of the changes lets it count, so that it makes no difference which change such a reader hears of first. For the same reason a state counts as good here only as described in section 4.4 under "Going back", also for a reader who has nothing yet, and even if this reader took it earlier, when entries were missing. So all readers end at the same state, whatever they took before, as soon as nothing is missing that this depends on. Until then they may stay at different ones. Entries that only its own branch had are gone as after any going back (section 4.4). If that cannot be told because something is missing, the reader stays. Only whoever took a state signed with one of the new keys, or a later one, stays there; in an official list nobody does, because the log says for all what holds. If one `last` cannot be had, everybody stays. A planned change ends the second case.

**Why final?** Without the second rule, every old pair of keys would stay dangerous for ever: whoever found one years later could take the list over from where it was then, or bring it to a standstill. The price: whoever was cut off when a change came
may follow another key than the rest, and a thief who supplies a reader alone for 90 days, and signs new states all the while, still wins. If a list does not change any more, its last change of key never becomes final. The software shows both changes then, and its operator can take the list in anew. Without a log, whoever reads a list for the first time has no memory and goes by rules 3 and 4 alone.

**After a change, the old key and the old recovery key MUST be destroyed** as soon as the change has reached the copies the keeper relies on.

Whoever still has both keys SHOULD always make a planned change, and the software MUST NOT sign a second planned one after the same `after`, also not to mend a wrong `last`: two planned ones stop the list for good. Whoever loses the recovery key, or has both stolen, begins a new list. For a catalogue, `from` leads over to it.

A change of key is valid **without the log**. It is entered there as soon as possible, but whoever runs the log cannot prevent it.

### 4.6 Catalogues, shelves and holdings

**An entry of a catalogue:**

```json
{
  "work": "sha256:…",
  "title": "Faust. Der Tragödie erster Teil",
  "by": ["Johann Wolfgang von Goethe"],
  "lang": ["de"],
  "made": "1808",
  "kind": "text",
  "stage": "corrected",
  "size": 190512,
  "class": "text",
  "changed": 41,
  "sponsor": "sha256:…",
  "rights": [{"in": "*", "status": "public-domain", "since": 41}, {"in": "PT", "status": "licence", "licence": "CC-BY-4.0", "since": 41}]
}
```

| Member | Values |
|---|---|
| `kind` | `text`, `scan`; later `sound`, `image`, `film` |
| `stage` | of a text: `machine`, `corrected`, `checked` |
| `of` | of a scan: the work whose text it belongs to |
| `size` | the bytes of the manifest and all files together, so that a node knows beforehand whether there is room; a work of another size is treated as `missing` |
| `class` | `text`: up to 64 MiB, at least five copies; `large`: everything else, at least three (section 6.1). It MUST be what `size` says |
| `changed` | the number of the state in which the entry was added, or in which its `class` last changed. Nothing else raises it |
| `sponsor` | the id of the operator who brought the work in, if there is one; valid only if that operator says so too (see below). Without it the entry is just as valid, for example in a catalogue kept on a single device; the work then depends on the pledges for its shelf alone |
| `rights` | per country (ISO 3166-1, or `*`): `public-domain`, `licence` with its SPDX name in the member `licence`, `consent` – these three are cleared – or `unknown`. `since` is the number of the state since which it has been cleared without a break. Each `in` stands there once; a country's own beats `*` |
| `removed` | the day and the reason, if the catalogue no longer recommends the work. **OPEN:** its form; until then it is kept like an unknown member |

**Missing and wrong values.** Two programs that differ here would part their readers:

| Member | If it is missing | If it is wrong |
|---|---|---|
| `work`, `title`, `kind`, `size`, `class`, `changed` | the state is refused | the state is refused. Any text may stand in `kind`; one the reader does not know is shown as it is |
| `by`, `lang`, `rights` | the same as empty | not a list of texts, or of rights: the state is refused |
| `made`, `stage` | – | not a text: the state is refused. Any text may stand there |
| `of`, `sponsor`, `removed` | – | kept like an unknown member |
| `in` of a right | the state is refused | a text that is neither `*` nor two capital letters: the right is kept and counts as not cleared |
| `status` of a right | the state is refused | a text that is none of the four: the right is kept and counts as not cleared |
| `since` of a right | refused if the right is cleared | the state is refused. If the right does not count as cleared, any number may stand there |
| `shelves` of a state, or a class in it | 0 bits | a class other than `text` and `large`: the state is refused, as a fault of the chain |

- A reader MUST refuse a state in which an entry was added or its `class` changed, or a right became cleared, and `changed` or `since` does not name a state after the last one the reader took. So nobody can enter
  a new work as if it had long been there.
- The same holds for what was there before: `changed`, and `since` of a right that stays cleared, either keep their value or name a state after the last one the reader took. Neither `changed` nor the `since` of a cleared right may name a state later than
  the one they stand in. The keeper's software raises them only for the reasons named here and in section 4.3. If `changed` could be lowered, a work would seem to be covered by pledges that never meant it. All other corrections are free and touch no pledge.
- **An entry never disappears.** A state that lacks an entry the last one had is refused. `removed` marks an entry; it asks nobody to delete anything. The work stays on
  its shelf and stays covered by pledges until an operator excludes it. Official operators exclude works for which the consent of the author has ended.
- `rights` states what the catalogue has recorded. The protocol does not act on it, and a node MAY.

**A shelf** is the part of a catalogue whose works have the same class and begin with the same bits of their hash. A cookery book stands next to a
novel next to a banned pamphlet. The state of a catalogue says how many bits it uses: `"shelves": {"text": 10, "large": 4}`.

- **At least 250 works per shelf** on average. A node MUST refuse a state that uses more bits than that allows, or fewer than half as many as it could, rounded down. A catalogue with fewer than 500 works of a
  class has one shelf for it.
- **A class with few works cannot hide any of them.** If a catalogue has three large works, a pledge for them names three works. The software says so before such a pledge is made.
- If a catalogue grows and uses one more bit, each shelf splits into two. A pledge for the old one then covers both. If it uses fewer bits, a pledge covers the works whose hash begins with its own bits.
- **Shelves are random only if whoever lists works is honest.** With about 1,000 attempts, a manifest can be made that lands on a chosen one of 1,024 shelves.
  The limit of the class keeps the damage small, and an operator can exclude the work.

**A pledge:**

```json
{
  "catalogue": "sha256:…",
  "class": "text",
  "shelf": "0110100111",
  "up_to": {"number": 41, "state": "sha256:…"},
  "since": "2027-02-01",
  "rights_in": "PT",
  "missing": ["sha256:…"],
  "except": ["sha256:…"]
}
```

- **What it covers:** the works on the shelf whose `changed` is not higher than the number in `up_to`, except those in `missing` and `except`. Since entries never disappear, this can always be told from
  the newest state of the catalogue.
- **Once covered, always covered.** A work a pledge has covered stays covered, counted and answered (section 5.4) as long as the pledge stands and the node keeps the work – also if its `changed` is raised, if the state in `up_to` becomes void, or if
  its entry is gone. Only the operator ends that, with `except` or by giving notice. Whoever has followed the list knows it from there; whoever reads it for the first time asks the holder, and what it can show counts.
- **`up_to` counts only as far as it can be checked:** up to the state of the reader's own chain with this id and number. If the reader does not know this state, the pledge covers what it covered before.
- `up_to` may stay behind the catalogue, for example because the disk is full. That is normal and breaks nothing: the pledge holds for the older works, and the newer ones look for another keeper.
- `missing` is written **by the software**: works the node could not get from any holder, or whose bytes were wrong. It tries them again. So one bad entry does not hold up
  a shelf, and everyone sees what is lacking.
- **More than 1,000 works in `missing`** mean that something is wrong with the catalogue. Then the node stops at the last state with which this was not so and tells its operator. **It never gives up a shelf by itself**;
  otherwise invented entries could be used to clear a shelf everywhere. Works marked `removed` do not count towards the 1,000, so the keeper can repair this.
- `except` is written **by the operator**: works they do not want to keep, or may not. It is public, because others have to replace the copy. Whoever does not want
  to show it gives up the shelf.
- `rights_in` limits the pledge to works whose rights the catalogue records as cleared in that country, with a `since` not higher than `up_to`. Whoever uses it trusts the catalogue in this.
- If a work changes its class, it moves to another shelf. A node keeps it until enough copies are pledged there.
- The state of the holdings carries `"notice_days": 90`, valid for all pledges, and `"supports"`: the catalogues from
  which the node takes on shelves.
- **Giving notice** adds `"until": "2027-08-01"`, at least the days of notice ahead. Until then the pledge holds. `"at_least_until"` promises a fixed term.
- An entry that disappears without notice is a broken pledge. Its copies stop counting at once.

**The sponsor** keeps the works they bring in, wherever these stand, and says so in the holdings of one of their nodes:

```json
{"catalogue": "sha256:…", "sponsors": "sha256:…", "since": "2027-02-01"}
```

Only if both say so, the catalogue and the sponsor, is somebody a sponsor. The software MUST NOT show or count a sponsor whom only the catalogue names; otherwise a catalogue could pin a banned book on anyone. The
entry counts as a pledge for this one work. The sponsor MAY take it back, without notice, once the work has as many other copies as the aim.

### 4.7 A catalogue that continues another

If a group parts ways with a catalogue, or its keys are lost, a new one names the old in `from`. Pledges for the old catalogue then count for the new one
too, for all works that stood in the named state. So nobody has to fetch anything twice, and no work loses its copies in a split.

### 4.8 Operators

An operator has a list of its own, of the kind `operator`, with its nodes:

```json
{"node": "sha256:…", "country": "PT", "host": "home", "roads": [{"tor": "….onion:4040"}, {"https": "https://books.example.org"}, {"peer": "books.example.org:4040"}, {"via": "sha256:…"}]}
```

- `country` is where the node stands, `host` the company whose machine or data centre it is in, or `home`. Both are the operator's own word: they help against carelessness, not against lies.
- The founding record of the node's holdings names the operator in turn, as `"operator"`. A node belongs to an operator only if **both** say so.

Nobody can prove by technical means who an operator is. So lists of the kind `operators` say whom somebody **knows**:

```json
{"operator": "sha256:…", "name": "Example Library", "country": "PT"}
```

- Operators are counted by their id, never by their name. The same operator on two lists counts once.
- An operator chooses which of these lists to follow, and puts them in order. If they disagree about a country, the first one holds.
- falkOSS keeps one; others can keep their own. On the list of falkOSS, two operators already on it vouch for a new one, and falkOSS talks to
  them in person; the first ones it takes in itself.
- Private people are listed only if they agree to having their name and country there. The list can be changed, so a name can be taken out of the current state again. The log carries no names, only ids, keys and signatures.
- What remains: one person can appear with two keys if the keeper of a list does not notice, and whoever follows a careless list counts what it lets in.

## 5. The messages

A request has a kind and a number; the answer carries the same number. Answers to `get` are followed by raw bytes.

### 5.1 `hello`

```json
{"hello": {"versions": [0], "node": "sha256:…"}}
```

An open node names itself and proves it (section 8.3); if its key is not known yet, the answer encloses its founding record and changes of key. **A silent node names only the versions.** An open node does the same when it checks as a stranger (section 6.2). Both use the highest version they share; if
there is none, the connection ends.

### 5.2 `states`

"What is new?" The asker names the lists it wants and, for each, where it stands: the number and id of its newest state and the id of the newest change of key it follows. `null` means that it has nothing of the list.

```json
{"states": {"have": {"sha256:…": {"number": 41, "state": "sha256:…", "keys": "sha256:…"}, "sha256:…": null}, "wait": 25}}
```

- **If the state or the change of key is another one than its own, the answerer sends the newest state it took and all changes of key, whatever the numbers say;** with `null`, the founding record as well. Otherwise nobody who followed a thief would ever hear of
  the rescue, and two states with the same number would look like nothing new.
- What it gets, the asker checks and compares as in section 4. If the answerer is only behind, nothing happens.
- With `wait`, the answer may take up to that many seconds if there is nothing new, at most 25. If the answer came at once and brought only what the asker already had, the other is behind: the asker sends it `wait` again only after an hour, or when it has something new itself.
- If the answerer knows branches that contradict its newest state or, going on from it, each other (section 4.4), it names their ends as `branches`, at most 100, in every answer for this list. It also names two kinds of ends that contradict nothing any more: those a resolution joined while their entries could not be had, and earlier ends of a branch that had a work which a later state of it dropped. Otherwise whoever hears only of the later end never learns of the loss. Ends of a contradiction that lasts come first. A branch it has not named to this asker on this connection is something new, also if both stand at the same state. That is only a hint: the asker fetches and checks each like any other state.
- If not everything fits, the answer says `"more": true`, and the asker asks again with what it has now. Whoever follows more lists than fit into one request sends several.
- An open node MAY enclose the newest state of its own holdings. That is the only thing one node tells another unasked. The other checks
  the signature and MAY ignore it.

### 5.3 `changes`

"What changed in this list since number 41?" The answer holds the added and changed entries, and for holdings the sort keys of those that are gone.

```json
{"changes": {"list": "sha256:…", "since": 41}}
```

The asker applies them, builds the parts – as many as the state says – and the index again and compares the hash with the state. If it does not match, it discards the
answer and fetches the parts. So the answer needs no trust. A node that lacks the index or a part of the old state answers `unknown`.

### 5.4 `get`

"Give me these bytes": manifests, files, parts, indexes – and signed objects under their id.

```json
{"get": {"hash": "sha256:…", "from": 0, "length": 1048576}}
```

- An interrupted transfer goes on where it stopped.
- With `"chunk": 17` instead of a range, and the hash of a file, the answer is that chunk with its path in the Merkle tree. It can be checked at
  once, also by someone who has nothing but the manifest.
- The asker stores nothing under a hash before the hash has been checked, and stops at the largest size the kind of object may have (section 11).
- A node answers for a work only if one of its pledges covers it, otherwise `unknown`, also when it has the work. The same holds for `prove`.
  Otherwise a stranger could find out by asking what the holdings do not say.
- **What a pledge covers is given to everyone alike**, known or not. Whoever refuses it to strangers does not keep it for the readers, and the checks look for that.

### 5.5 `prove`

"Do you still have this file?", asked by someone who has it too. It is answered only for nodes of operators on a list the asked node follows. The asker chooses chunks at random and a fresh random value.

```json
{"prove": {"file": "sha256:…", "chunks": [3, 981, 4410], "nonce": "…32 bytes…"}}
```

The answer is the SHA-256 of the canonical JSON of `["neforgeso prove v0", nonce, id of the asked node, file, chunks]`, directly followed by the bytes of the chunks in the order named. The asker computes the
same and compares. No work travels.

- Because chunks and nonce are new each time, an answer cannot be prepared or repeated.
- If a tenth of a file is missing, 64 random chunks find it in 99.9 % of the cases; if one hundredth is missing, in 47 %. This is about one
  file; section 6.2 makes sure that all works have their turn.
- **What it does not show:** where the copy is. A node could fetch the chunks from another one. That is why only known operators count.

### 5.6 `log`

A file of the log (section 9), named by its path as C2SP `tlog-tiles` defines it.

```json
{"log": {"origin": "log.example.org", "path": "checkpoint"}}
```

Every node keeps the log of the lists it follows and hands it on. So it can be read on every road, also without the one who runs it.

### 5.7 `register`, `connect`, `address` and `direct`

For gateways and direct ways, sections 8.4 and 8.6.

### 5.8 Signed answers

With `"signed": true` in a request, the answer – also an error – carries the node's signature over the hash of the request and the hash of the answer with all its raw bytes. Such a request MUST carry `"fresh"`, 32 random bytes; otherwise old answers
could be collected and shown again for a node that is long gone. On HTTPS, a node that checks
another MUST ask for it, because there the certificate only shows who answers for a domain. Unsigned answers to a check count as no answer.

### 5.9 Errors

| Error | Meaning |
|---|---|
| `unknown` | this node does not have it, or does not say why it does not give it |
| `busy` | later; with the seconds to wait |
| `too_large` | more than the limits allow |
| `invalid` | the request cannot be read |

There is no error that says "forbidden here". An operator who blocks a work without a word answers `unknown`; then this work no longer counts for them, and others see that it is lacking. Whoever says it openly uses `except`.

## 6. Keeping the copies

This section describes what each open node does by itself. Copies are counted by work and taken on by shelf. Nobody assigns anything.

### 6.1 Counting

For each node, a pledge is in one of three states:

| State | When |
|---|---|
| **good** | the last check by this node succeeded |
| **unchecked** | this node has not checked it yet |
| **failed** | three attempts failed (section 6.2), or for 45 days none succeeded |

**Unchecked is not lost.** Otherwise every new node, and every new pledge, would set off a wave of needless copies.

For each work, a node counts two numbers. A copy counts if it is with an operator on a list the node follows, and if a pledge covers it that has not failed. Several nodes of one operator count once. A node that can be reached only in a
private network does not count.

- **Copies there:** all of these.
- **Copies that stay:** without those under notice.

**How many.** Numbers of copies, countries and witnesses are primes, and each has a minimum and an aim:

| | Minimum | Aim |
|---|---|---|
| copies, class `text` | 5 | 7 |
| copies, class `large` | 3 | 5 |
| countries | 3 | 5 |

Until a loss is noticed and made good, weeks go by, and the copies between minimum and aim bridge them. In a simulation of texts they were below five copies for 1.4 % of the time when the aim was
five copies in three countries, and for less than 0.01 % with the numbers given here.

**A work is short** if fewer copies stay than the aim, or if they are in fewer countries than the aim. It is counted by work, never by shelf, because a shelf may be kept five times and one book in it only twice.

- **A work nobody can deliver is not short but lost.** The software shows it. It sets off no copying, since a further empty place on a shelf helps nobody.
- **New works** and works that changed their class are given 14 days, so that the holders of the shelf can follow.
- **Three countries are few.** If all copies are in countries that ban a work at the same time, it is gone at once, and no repair helps. The software shows for each work in how many countries it is, and nodes in new countries go first
  (section 6.4).
- If three or more copies are with the same `host`, the software warns: one company could then switch them off together.

Two nodes that follow different lists may count differently; this is intended.

### 6.2 Checking

**Every open node checks every pledge for the catalogues it supports, also for shelves it does not keep.** Otherwise those who could help would never learn of a loss.

- **A sample, about once a month,** at random times: five works on the shelf, chosen at random, one random chunk each with `get`. The node fetches the
  manifests for this, but not the works.
- **Every third round as a stranger:** through Tor, without naming itself, and exactly as a reader would: it fetches one of the five works as a whole, in ranges. Otherwise a node could answer all checks and still refuse whole books. The asked node proves its key all the same, so the answer can be held against it. Whoever answers a known node but says `unknown` to a stranger has failed. `busy` to a stranger is
  shown to the operator of the checking node, but is no failure, since a flood can be the reason.
- **Every work once a year:** whoever keeps the same shelf also goes through all its works in turn with `prove`, for a shelf of 250 about 21 a month. The sample alone would find a single missing book only after five years on average.
- **Hints.** Whoever finds a fault adds it to the state of its holdings: `"doubts": [{"node": "sha256:…", "work": "sha256:…"}]`, at most 100, each for 60 days. Nobody has to believe it; others only check there first,
  **as a stranger**. Otherwise someone who refuses a book only to strangers would pass every time.
- **The node that is meant** reads the hints about itself, looks at the work, and replaces it within a day if it is damaged. Otherwise one damaged book makes others copy the whole shelf.
- Sponsored works are checked only while they are short of other copies.

**What counts as a failure:**

- A node that does not answer is tried again on its other roads. `busy` is neither success nor failure. A direct way that fails (section 8.6) or one gateway that does not answer is not a failed check.
- A failed check is repeated after an hour and after a day, **with the same works and the same chunks**.
- If the node answers but lacks a work, the copy of **this work** has failed. If three different works have failed, or the node does not answer at all, the whole pledge has.
- One successful round after that, with the failed works in it, makes it good again.

One hundred operators who each check 1,024 shelves with seven holders move at most 9.4 GB a month each. **OPEN:** above that, each node checks only a share of the shelves, chosen anew each month; the others stay
unchecked for it, which does no harm.

Each node also reads its own copies again in turn, and replaces damaged chunks from other holders.

### 6.3 Taking on

If works on a shelf are short, a node may take the shelf on if it supports the catalogue and there is room for the sum of the `size` of all works on it.

- **Before it begins, it MUST check all pledges for this shelf again that it has not checked yet, or that have failed for it, as a whole or for single works.** Then it counts once more. Most outages are over by then, and without this
  step they caused most of the copying in the simulation.
- **It takes the shelf on only if that helps:** if at least one work is short that it would really keep, so not one it excludes, and if it adds a copy where the number is short, or a new country where only the countries are.
- **Notice** given: such copies do not stay, so the replacement is sought at once, while they are still there.
- **Failed checks:** others begin to copy only after 14 days, or at once if fewer than three copies are left that are **good** (two for `large`). Most
  outages end by themselves, and a state that cuts nodes off for a day should not fill the disks of all others.
- Whoever waited for the same shelf checks a new pledge at once and then stands down.

### 6.4 Who goes first

If all began at once, there would be hundreds of copies. So each node computes a rank for every known operator who supports the catalogue: the hash of `["neforgeso rank v0", week, catalogue, class, shelf, operator]`, with the calendar week in UTC as in `2027-W05`.
The lowest goes first; each further place waits six hours longer, or one hour if there are more than 100 operators. Operators in a country that has no copy yet move ahead, then those with another `host`.

- **A wait goes on** with the rank it began with, also when a new week begins.
- Whoever waits for a shelf takes newer states of holdings at once, not only one a day.
- Whoever finds after waiting that nothing is short any more does nothing.
- **The order can be known in advance, and to a degree arranged,** by choosing a suitable key before being listed. This is accepted: such an operator has to stand on a list, and a pledge that is not kept fails its first
  check. An order nobody can foresee would have to come from the log, which could then influence it.

### 6.5 Too many copies

The operator with the highest rank among the holders MAY leave a shelf early, with 30 days' notice, marked `"surplus": true`, if for 60 days **every single work** on the shelf would have had as many staying, good copies as the aim without them, in as many countries as the aim.

- While such a notice runs for a shelf, no other holder gives one. If two do so at the same time, the one with the lower rank takes it back.
- If a work becomes short before the 30 days are over, the notice is taken back.
- A pledge with `at_least_until` stays.

## 7. Silent nodes

Nobody in danger should have to carry the minimum. The copies that count are kept by operators who can do so in the open.

A **silent node**

- publishes no holdings, is on no operator list, and names neither itself nor a key,
- accepts no connections, answers nobody and checks its copies only by itself,
- fetches whole shelves, never single works, and updates of a shelf only when at least 50 works are new or 30 days have passed,
- takes a new work only when at least three operators **on a list it follows** have pledged it (two for `large`), and chooses among them at random. Otherwise somebody could list a work that only their own server has, and see who comes for it,
- asks for a list as if it had nothing of it (`null`), and fetches parts instead of `changes`: the exact state it had last would tell that it is the same node as weeks ago,
- asks for each catalogue on a connection, and a way through Tor, of its own, because the set of lists somebody follows can be as telling as a name.

**Whoever serves a silent node sees what it fetches:** the catalogue, the shelf and the works – and, without Tor, its address. A state can run such a server itself.
Therefore:

- A silent node uses **Tor or a folder**, or a private network its operator has entered (section 8.7). A direct connection is possible, but has to be chosen, with a warning that says exactly this.
- It MUST NOT fall back from Tor to a direct connection by itself. If Tor does not work, it waits and says so.

**The first start makes no connection at all.** In some countries, using Tor already draws attention. So the software first asks how it may reach others: only by folder, through Tor (also with
bridges), or directly. Every new node is silent. Becoming an open node is a decision of its own; before it, the software says what will be public: the operator, the country, the
address, the catalogues and the shelves – and that other known operators see the home address if direct ways are switched on (section 8.6).

A silent node can pass on its copies in a folder (section 8.1). If the open nodes are lost, silent ones can become open, and the library comes back from them. Until then nobody
knows how many there are, and they are not counted on.

**What remains visible:** Tor hides who is talking to whom, not that Tor is used, and someone who watches both ends can compare times and amounts. A device that is taken away can be searched: the store SHOULD be
encrypted, but that protects only while it is locked. For people in serious danger, **a folder passed from hand to hand is the safest road**.

## 8. The roads

What is said is the same on all of them. An open node SHOULD offer at least two, one of them Tor.

### 8.1 A folder: disk, stick or web server

```
neforgeso/
  v0/
    bytes/sha256/ab/<hex>    bytes under their hash
    signed/sha256/ab/<hex>   signed objects under their id
    lists/<id>/state         the newest state of a list that the writer took
    lists/<id>/keys          the ids of its changes of key, in order
    lists/<id>/branches      the ends of other branches, if there is a contradiction
    log/<origin>/…           the log
```

`<hex>` is all 64 digits of the hash, and `ab` stands for the first two of them. This is how `kernoid-blob` keeps files in a folder, so a node's store and a stick look the same.

- `<id>` is the 64 digits of the list's id, without `sha256:`. Many sticks use a file system that allows no colon in a name.
- `state` holds one id, `keys` an array of ids, both as canonical JSON: `"sha256:…"` and `["sha256:…", "sha256:…"]`. Without a change of key, `keys` is `[]` or missing. An id in it that leads to nothing is
  passed over and shown, since a name alone proves nothing. But a change that the reader follows already has to be there, in the folder or with the reader: if neither has it, the reader stays (section 4.3). `keys` and `branches` are written after the objects they name.
- **Below `neforgeso/` there are only ordinary folders and files.** A program that writes MUST refuse links there, and opens nothing that is no ordinary file. Otherwise a prepared stick could make it write over files elsewhere.
- `state` is written last, when everything it leads to is there, also what the changes of key in `keys` lead to. So an interrupted copy still names the old state, or none; if none, it is incomplete, and nothing is taken from it.
- "Everything" means the signed states that `previous` and `resumes` lead to, and of index and parts those that are never dropped (section 4.3), as far as they can be had. **Whoever stands at or after a state with `resumes` of which an end is missing** (section 4.4) writes the folder without that one, and the software tells whoever writes it. Nothing in the folder says so: a reader sees from the signed states what is missing, and names it. Whoever goes back, or stands at that state or after it, can use such a folder; whoever comes new or stands before it waits for the end.
- **A folder names one newest state per list.** If whoever writes it knows branches that contradict this state or, going on from it, each other (section 4.4), `branches` holds their ends, and the other two kinds that section 5.2 names, an array of at most 100 ids like `keys`, and the folder has their states with the index and the parts of each end. Those already named there stay, as long as they
  contradict the state or each other. So a keeper without a network learns of a branch that only a reader with two sticks has seen. It is only a hint: each end is checked like any other state, and one that leads to nothing is passed over.

The folder is complete in itself: founding records with their keys are in `signed`, so a reader can check, search and read without any network. A node can start
from it. Whoever puts it on an ordinary web server has a mirror.

Who is right at the start? A folder can be made up entirely. So the software comes with the ids of a few lists and the keys of the log and its witnesses. **OPEN:** how someone checks the software itself.

### 8.2 HTTPS

- **For readers:** the folder above, with `GET` and ranges. No program has to run on the server, and there is no address
  that takes a title. The server sees the reader's address and which bytes are fetched.
- **For nodes:** `POST /neforgeso/v0/ask` with one of the messages, with signed answers for checks (section 5.8).

### 8.3 Peer-to-peer

TCP with TLS 1.3 and the key exchange X25519MLKEM768, following the exchange between devices in KPR 0012, section 20: the certificate proves nothing;
instead, inside the connection, an open node signs its role (`dial` or `listen`), its own id, the id of the other as far as known, and a value that belongs to this connection alone (RFC 8446, 7.5).

- The listener MUST sign. The dialler signs if it is an open node; a silent one says nothing about itself.
- Whoever dials a certain node MUST end the connection if another one answers.
- A message is a length, JSON and raw bytes.

There is one difference from kernoid: there, a stranger learns nothing at all. A public library answers strangers. The connection
SHOULD look like ordinary HTTPS from outside: on port 443 where that is possible, and with nothing in its open part, such as the server name, that says neforgeso. More disguise than that is left to Tor and its bridges.

### 8.4 Through a gateway

An open node behind a home router connects to a gateway as in 8.3 and sends `register`. Because it has proved its key on this connection, nobody can register in its name. The gateway answers with the address
it sees. The node keeps the connection open with a sign of life every ten seconds.

```json
{"connect": {"node": "sha256:…"}}
```

With `connect`, somebody asks the gateway to be put through. The gateway opens a pipe to the registered node, and through it both make a connection of their own as in 8.3. The gateway tells nobody the address of another by itself.

```json
{"address": {"pipe": 7}}
```

Only when **both** ends of a pipe have asked for it with `address`, the gateway tells each the addresses at which it sees the other. A node asks only when it is about to begin a direct way with a node it would do that with (section 8.6). Otherwise any stranger with
a node could collect the home addresses of all others.

- The gateway **cannot read** what passes and cannot take the node's place, since it does not have its key. It does see who is connected with whom, when, and how much passes.
- It can refuse or cut. So a failed attempt through one gateway is not a failed check until another road was tried. A node SHOULD use two gateways of different operators, and offer
  Tor as well, which needs no gateway.
- Piped connections are counted per registered node, not by the address of the gateway.

### 8.5 Tor

From the first version on, for two purposes:

- **To ask without being seen.** Silent nodes and readers reach open nodes through Tor. Every catalogue gets a circuit of its own.
- **To be reachable without a domain.** An open node offers an onion address. It works behind home routers, and no domain can be taken away. The connection inside is that of 8.3, so the node proves its
  key and not only its onion address.

A silent reader SHOULD prefer onion addresses, so that no exit of the Tor network sees anything. Whoever fetches much SHOULD spread it over time; the Tor network is run by volunteers as well.

Tor is not written anew: people's safety rests on it, and a client that behaves differently from all others would stand out. Arti, the Tor Project's implementation in Rust, can be built in as a library and can keep connections apart. **OPEN:** whether its onion services are ready for this
purpose; its own guide to them still warned of serious problems when checked. If not, open nodes use the established Tor program for their onion address.

### 8.6 Directly through routers

From the first version on. Two nodes behind home routers find a direct way, so that much data does not have to pass the gateway. It begins where 8.4 ends: both
already have a connection of their own through the pipe, and both have proved their keys on it.

**When.** Only before a transfer of more than 32 MiB. Checks and lists stay on the pipe. Otherwise one operator could collect the home addresses of all others simply by checking them.

**With whom.** Only with nodes of operators on the lists a node follows. An operator can switch it off. A node that hides its address, or reaches its gateway through Tor, neither offers nor accepts it. **Silent nodes never use it.**

```json
{"direct": {"addresses": ["203.0.113.7:4040", "[2001:db8::7]:4040"]}}
```

0. Both ask the gateway for the other's address (`address`, section 8.4).
1. **From the start,** a node opens its connections to the gateway with address reuse, from the port it also listens on, over IPv4 and IPv6 if it has both. So the gateway sees both addresses.
2. Each side sends `direct` with at most three addresses: those the gateway sees, and a port the router has opened. **The other takes an address only if the gateway has named the same IP address,** with a port from 1024 up. So nobody can
   send a node to the door of a third party.
3. Pairs are formed only of the same kind, IPv4 with IPv4 and IPv6 with IPv6; all are tried at once.
4. Each measures how long a message takes to the other and back. The one that dialled the first connection, the **dialler**, says "now"; half that time later it begins, and the other begins when the word arrives. Each router takes the other side's packets for an
   answer and lets them in. TCP provides for such a simultaneous opening (RFC 9293, 3.5).
5. There are three attempts, two seconds apart. After that the pipe stays, and the next `direct` between the two is allowed after an hour.
6. On a new connection both prove their keys anew, as in 8.3, in the roles they had before. If several succeed, the dialler chooses one and says so on the pipe.
7. Only when both have confirmed the chosen one on itself is the pipe closed. The connection to the gateway stays.

With two gateways, the one whose pipe is in use counts. In a large measurement about 70 % of the attempts succeeded, with TCP as often as with QUIC, so no second transport is needed.

Asking the router to open a port (PCP, UPnP) changes the router, so the software asks the operator first. All of this is written by us: it needs nothing but TCP and the connection of 8.3.

### 8.7 In a private network

Tailscale, Headscale, plain WireGuard, the network of a school: nodes that share one reach each other directly, without a gateway and without opening anything. For this
protocol it is an ordinary road, HTTPS or peer-to-peer, to a private address.

- **It is set by hand.** The operator enters the ids and addresses, or names, of the other nodes: `{"node": "sha256:…", "peer": "100.101.102.103:4040"}`. The private network counts for nothing in
  itself: keys are proved and hashes checked as everywhere else.
- **Private addresses stay private.** They never appear in lists. Otherwise a list could make nodes knock on doors inside other people's networks. Unless its operator entered it, a node MUST NOT connect to an address
  - that the IANA registries of special-purpose addresses do not call globally reachable. Among these are the private ranges and `100.64.0.0/10`, which Tailscale uses and internet providers do too,
  - that holds an IPv4 address inside an IPv6 one (`::ffff:0:0/96`, `64:ff9b::/96`), unless that one is allowed itself,
  - that lies in a network the node is attached to, also with public IPv6 addresses, or that is its own address as seen from outside.

  What counts is the address that is really connected to, after the name lookup. Two nodes in one house therefore need an entry by hand.
- **It does not count alone.** A node that can be reached only in a private network does not count, not even for the others in it; otherwise they would think a work safe that nobody outside can get. To count, it needs a
  public road as well: Tor or a gateway is enough. Any member with a public road can be the gateway for the others.
- **Silent nodes** may use one with people they know. The others in it then see who fetches what, and a service that manages the network knows its members. Whoever is in danger should not rely
  on that; a server of one's own (Headscale) at least leaves out the company.
- neforgeso never needs such a network, and never sets one up by itself.

### 8.8 Finding each other

Addresses are in the lists of the operators. The software comes with several first addresses in different countries, onion addresses among them; a folder on a stick
does as well. There is **no public directory that is asked who has a work** (a distributed hash table), because
strangers would learn from the question who is looking for what. Whoever follows the holdings knows it without asking.

## 9. The log

The log is the one place with an order that is the same for everyone. It follows existing specifications: files as in C2SP
`tlog-tiles`, witnesses as in `tlog-witness` and `tlog-cosignature`. A state of the log is valid with the signatures of five of seven witnesses. So two may fail, and for two contradicting states three would have to be dishonest.

kernoid's own checkpoints (KPR 0013) do not serve here: they order events by hash and cannot show that a newer state only adds to an older one.

### 9.1 What is written into it

| Entry | When |
|---|---|
| `founded` | an official list begins |
| `state` | a new state of such a list |
| `branch` | a state of such a list that stands beside the others, before the state or the change of key that names it |
| `key` | a change of key of such a list; valid also before it is entered (section 4.5) |
| `removed` | an official operator marks a work as removed, with the reason |
| `refused` | an official catalogue refuses a work because it shows the abuse of children or exposes private people; only the reason, neither title nor hash |
| `protocol` | a new version of this document |

An entry of the first four kinds holds the **signed object itself**, not only its id. `tlog-tiles` allows 65,535 bytes for an entry, so such an object has at most 60 KiB. So whoever has the log has all that is needed to judge its lists, and nobody can enter an id to which nothing exists.

No works, no readers, and no names of private persons; operators appear with their id only.

### 9.2 What has to be checked

**Which states of a list hold** follows from the log alone. Everybody, the one who runs it too, goes through the entries of the list in their order and judges each **only by those before it**. A `state` holds if all of this is true:

- Its signature is valid, and its key is the one that counts by section 4.5, going by the changes of key entered so far. While two changes contradict each other, no new state holds.
- The change it names in `keys` is entered.
- Its `previous` is the newest state that holds and is signed with the same key. For the first state of a key it is the one the change names in `last`, for the first of the list the founding record.
- Every state it leads to, by `previous` or `resumes`, is entered, as `state` that holds or held, or as `branch`. An entry that was passed over is not entered for what comes after it; whoever needs that state hands it in again as `branch`.
- It has no fault of the chain, and leads to no more than 10,000 states (section 4.3).

Any other is **passed over**, like an entry that cannot be read: it takes up no number, and nothing can go on from it. The same object may be entered more than once; each entry is judged by itself.

A `key` counts if section 4.5 lets it, if its `after` and its `last` and what `last` leads to by `previous` are entered before it and have no fault of the chain, and if `last` does not lie before the one of the change before. Any other is passed over: so neither an invented `last` nor a slip of the keeper brings an official list to a standstill. When a change counts, the states it makes void hold no longer, and what its `last` leads to by `previous` holds.

**An unknown `v`** is not passed over if the key that counts has signed the entry, or for a change of key the recovery key, also the one before as long as only an emergency follows it. The reader cannot tell what it says, so it takes no later state, says that it needs a newer program, and goes on reading. What the key that counts signs meanwhile is entered for it as `branch`, so that a later `last` can name it. Once a change that it can read counts and leaves that entry out, it goes on from there. Behind a change with an unknown `v` only a planned one helps, and only if the other is an emergency; two planned ones contradict each other as always. So a thief cannot lock out older programs for good.

**The log** judges the same way before it enters something. It takes a signed object from anyone, if the founding record names this log and the log has admitted the list, and enters nothing that would be passed over, and nothing whose `v` it does not know. Whoever hands in a state or a change of key hands in what is missing before it, and the log enters that first, as `branch`, if the state or the change then holds. A further change of key with the same `after` is entered as well; which one counts, section 4.5 says. Whoever knows a change that the log lacks hands it in.

**Why this opens nothing to a thief** who has the current key, although the log can contain two states with the same number and key:

- **At most one of them holds at any point of the log.** To hold, the second would have to go on from the newest that holds, which is the first or a later one, and then its number would be higher. So it is passed over. The entries before it decide that alone, so no state from elsewhere changes it.
- **A faulty state uses up no number,** neither by a mistake of the log nor by its intent: the right one still goes on from the newest that holds. Nor does one that goes on from a faulty one.
- **Only a change of key makes a state that held hold no longer,** and frees its number. That needs the recovery key. Whoever reads on goes back as in section 4.4, and whoever has read less stands at an older point of the same order.
- **What remains to the thief is to be faster.** Then their state holds, and that of the keeper is passed over. As long as the list is not full, the keeper can go on from it or join both. With a planned change of key they get the list back: nothing the thief has entered holds that up, and the change shortens a list that the thief has filled. All they can put into the log counts towards the 10,000 states.

That speaks of states. **Changes of key are another matter:** whoever has one that the log lacks may stand elsewhere than the others until the log has it, and if a reader took one as final before the log did, for good. **OPEN:** whether in an official list a change counts only once the log has entered it, and only the log makes it final. Then nobody would part, but a log that refuses the rescue could stop it.

`founded` is entered only for lists the one who runs the log has admitted. The witnesses check only that the
log has grown and nothing in it was changed, not what it says. They sign at least once a week, also without new entries, so that everyone can tell how old a state is.

**By everyone who reads it:**

- A state of an official list MUST NOT be taken unless it holds in the newest valid state of the log that the reader knows. For that, a reader goes through all entries since the last one it read, not only the one it looks for; after it, sections 4.3 to 4.6 apply as to any list.
- **Beside the log there are no branches.** In an official list only states that hold could contradict each other, and so none does. Any other, whether it is not in the log, passed over there or entered as `branch`, stops nobody. One that is not in the log or passed over is kept and shown, because it can mean that the key was stolen. Otherwise a thief could part those who know of it from those who do not, which the log is there to prevent. A keeper who wants the works of such a state adds them to the next one, or joins it with `resumes`.
- Nodes compare the states of the log they have seen: with every node they check, they ask for its newest one. Two that contradict each other are kept, shown and handed on. They carry the signatures of at least three
  witnesses who signed both. Whoever knows both takes nothing new from either: the keepers found their lists anew with another log.
- Whoever runs the log can refuse an entry. The keeper of a list can then found it anew with another log, or without one, using `from`.

### 9.3 Without the log

If the log cannot be reached, what was taken stays valid: works, shelves, pledges, checks and repairs go on. New states of **official** lists have to wait; all other lists do not
need the log at all.

## 10. An example

A node in Portugal fails without notice. Its operator does not answer.

1. A school in Chile supports the catalogue but does not keep this shelf. In its monthly round it asks the Portuguese node for five chunks, on all its roads. No answer, nor after an hour and after a day.
   For the school, the pledge has failed: of seven copies six stay. That is above the minimum, but below the aim.
2. In the following days, others find the same, each for itself.
3. After 14 days the node is still gone. The school asks it once more, checks the pledges for this shelf it had not checked yet, counts again and computes the ranks: it comes first.
4. It adds up the sizes, sees that there is room, and fetches the shelf from two holders at once. It checks every hash. One work cannot be had anywhere; it goes into `missing`.
5. It signs a new state of its holdings with the pledge.
6. The others learn of it with `states`. Those who were waiting check it at once, count seven again and stand down.
7. If the Portuguese node comes back, there are eight. After 60 days, the holder with the highest rank may give 30 days' notice, and while it runs nobody else does.

Nobody had to be asked, and falkOSS had no part in it.

## 11. Limits

First values, to be tried in the pilot. Those marked * are the same for everybody, because otherwise one node would refuse a list another takes; what is larger is refused, and a transfer stops there. Of the others, each node MAY set lower ones.

| What | Limit |
|---|---|
| request | 64 KiB |
| answer without raw bytes | 4 MiB |
| range of a `get` | 1 MiB |
| manifest * | 4 MiB, 10,000 files |
| signed object * | 64 KiB; in an official list 60 KiB, so that it fits into the log |
| entry of a list * | 64 KiB |
| part, index * | 16 MiB |
| parts of a list * | 32,768 |
| states a list may have *, and those of lasting branches beside them | 10,000 each |
| a work of the class `text` * | 64 MiB |
| chunks of a `prove` | 64 |
| read from disk for `prove`, all askers together | 10 GiB a day |
| bytes sent a day | set by the operator; half of it kept for known operators |
| works in `missing` of a pledge | 1,000 |
| `doubts` | 100 |
| ends in `branches`, in `resumes` *, those a reader keeps in mind, and those it follows out of `resumes` of faulty states for one folder | 100 |
| `wait` | 25 seconds |
| connection without a request | closed after 60 seconds; not the one to a gateway |
| time to `hello` | 10 seconds |
| connections; from one address | 256; 16 |
| connections through Tor, all together | 64 |
| pipes to one registered node | 32 |
| addresses in `direct`; attempts | 3; 3 |
| lists an unknown node may make another store | 0 |

Connections through Tor have no address by which they could be told apart. So they have a share of their own, and a flood there leaves the other roads free. But for silent nodes Tor is the only road, so this share must not be easy to fill either:

- When it is full, a new connection takes the place of the one that has been idle longest, or else of the one that has received most.
- A quarter of it is kept for connections younger than a minute. The same holds for the pipes of a gateway.
- An onion address SHOULD ask for proof of work when many call at once, as the Tor program can. **OPEN:** whether Arti can.

A flood still makes a node slow. Then the asker goes to another holder, chosen at random.

## 12. What can go wrong

| Attack or fault | Answer | What remains |
|---|---|---|
| forged or damaged copies | every hash is checked before anything is stored, and again when read | – |
| a prepared stick | only ordinary files and folders; nothing is written through links | faults in the program that reads it |
| rubbish or illegal content pushed onto nodes | nothing can be pushed; a node fetches only what a catalogue it supports lists | a careless catalogue, and works aimed at a certain shelf |
| works that cannot be fetched, or invented by the thousand | `missing`; the shelf goes on, or stops at the last good state; nobody gives it up | new works on it wait |
| a thousand false nodes | only known operators count, each once | an operator list that lets the wrong ones in |
| a node that only pretends to keep a work | everyone checks for themselves, every work once a year | it can fetch the chunks from others and is then not found out; what protects is whom a list takes in, and the copies above the minimum |
| an operator who keeps a work but does not give it to readers | every third round of checks comes from a stranger | answering strangers with `busy` is only shown |
| somebody named as sponsor against their will | valid only if they say so themselves | the entry in the catalogue, which the software does not show |
| all copies in countries that ban the work at once | nodes in new countries first; the software shows the number | with only three countries this can happen, so the aim is five |
| all copies with one company | `host`, a warning, and others first | wrong statements |
| an old state shown as the newest | the time in the witnesses' signatures | lists without a log |
| a signed state that everybody has lost | every node that follows a list keeps all of them | whoever comes new, stands before it, or has to go back past it takes nothing later; if nobody finds it, the keeper changes the key with a `last` before it and enters all works again. If the lost state is not later than the `last` of the change before, a new list begins, for a catalogue with `from` |
| a keeper who shows different people different lists | the chain of states, log and witnesses | three dishonest witnesses are enough for a while, until states are compared |
| stolen key, or a stolen recovery key | a planned change with both keys beats all others; readers go back to the last valid state | whoever steals both can take the list over or bring it to a standstill; then a new one begins |
| a stolen recovery key, and a change that names an invented state in `last` | a planned change beats it | until then everybody who heard of it stands still, and whoever comes new gets nothing |
| an old pair of keys, found years later | a change is final once the list went on for 90 days with it | readers without a log who come new; so old keys have to be destroyed |
| a keeper who removes a book by a second branch or a very early `last` | every work of all branches has to be there, as long as somebody has their entries; what was covered stays covered; entries that are gone are shown | with both keys, entries can be left out; the works stay |
| a keeper who raises `changed` all the time | once covered, always covered | whoever comes new has to ask the holders |
| lost log, or one that refuses entries | pledges and repairs do not need it; `from` | official lists stand still until then |
| nodes cut off for a short time | 14 days before others copy | a shelf with few copies is copied at once |
| a gateway that listens or cuts | encrypted from node to node; other roads | it sees who talks to whom |
| a list that sends nodes to addresses inside other networks | only public addresses are taken from lists and messages | – |
| home addresses seen on the direct way | only for known operators and large transfers, and only if both ask; can be switched off | those operators, and the gateway, see it |
| flooding with requests | limits per address and per road, a daily budget with a part for known operators, `busy` | attacks from many addresses |
| holdings show who keeps a banned book | shelves of at least 250 works, mixed by hash; silent nodes | the catalogue an open node supports is visible; classes with few works |
| **a server that watches silent nodes** | Tor, or a folder; new works only when three operators have them | what is fetched is seen, but not by whom; use of Tor itself |
| **readers watched on HTTPS** | Tor, or a folder; whole shelves instead of single titles | without Tor, the address and the bytes |

Nor do shelves protect whoever **lists** or **sponsors** a work: they have said so themselves, in public. Catalogues with banned books have to be kept by people who are safe.

Until an independent review, neforgeso promises nobody protection.

## 13. What it is built from

The rule of all falkOSS projects holds here as well ([practices](https://github.com/falkoss/starterpack/blob/main/docs/practices.md), `own-code`): what kernoid has is used, the rest is written by us. The
exception is what security rests on: cryptographic primitives, TLS and Tor stay with established libraries. What the whole Rust ecosystem shares, such as serde and tokio, is not replaced either.

| Needed | In kernoid | State |
|---|---|---|
| canonical JSON, hashes | `kernoid-core` | exists |
| Merkle trees over chunks | `kernoid-core` | root and check exist; making the proof for any bytes is not public yet |
| hybrid keys and signatures, signed events | `kernoid-crypt`, KPR 0013 | exists |
| files under their hash | `kernoid-blob` | exists; whole files are checked on every read, ranges are not – the node checks those against `tree` |
| requests over HTTPS | `kernoid-http` | the client exists |
| connection between two nodes | `kernoid-spaces`, KPR 0012, 16 to 22 | for closed groups; that part is a draft until it is reviewed. **OPEN:** a channel for strangers of its own |
| direct ways through routers, gateway | – | missing; own code |
| a log with order and witnesses | – | missing; own code, following C2SP |
| Tor | – | Arti, from outside |

## 14. Open points

- **OPEN:** whether it helps or harms an operator before the law that nobody picks the single works on a shelf. Needs legal advice.
- Somebody in danger suggests a work through a person of trust in a safe place, who becomes the sponsor. The protocol has no channel of its own for this, and promises no protection.
- **OPEN:** whether a list can be shortened when it stands in the log (4.3).
- **OPEN:** how large a state may be (4.3).
- **OPEN:** how many changes of key a list may have (4.5). Whoever steals the recovery key can sign any number.
- **OPEN:** whether a change of key of an official list counts before the log has entered it (9.2).
- **OPEN:** how a refused state is handed on (4.3).
- **OPEN:** how somebody new can tell that a change of key has stood in the log for 90 days (4.5).
- **OPEN:** the form of `removed` in a catalogue entry (4.6).
- **OPEN:** who keeps operator lists besides falkOSS (4.8).
- **OPEN:** whether witnesses use the hybrid keys as well. C2SP defines Ed25519 and ML-DSA-44 and recommends the latter for new ones.
- **OPEN:** Arti's onion services, and whether they can ask callers for proof of work, and how large shelves behave in the Tor network (8.5).
- **OPEN:** whether the numbers hold: days before copying, interval of checks, works per shelf, days of grace. The simulation assumed how often nodes fail; the pilot has to measure it.
- The library with the protocol is AGPL-3.0-or-later like the node (decided 2026-12-28). This document is CC BY 4.0, so anybody may write an implementation of their own under another licence.

## Sources

Checked 2026-12-28.

- kernoid: [KPR 0012, Spaces and streams](https://github.com/kernoid/kernoid/blob/main/kpr/0012-streams.md),
  [KPR 0013, Signed events](https://github.com/kernoid/kernoid/blob/main/kpr/0013-signed-events.md)
- C2SP: [tlog-tiles](https://c2sp.org/tlog-tiles), [tlog-witness](https://c2sp.org/tlog-witness),
  [tlog-cosignature](https://c2sp.org/tlog-cosignature)
- Arti 2.9: [repository](https://gitlab.torproject.org/tpo/core/arti),
  [guide to onion services](https://gitlab.torproject.org/tpo/core/arti/-/blob/main/doc/OnionService.md)
- Recognising a known file although it is stored encrypted: [Convergent encryption](https://en.wikipedia.org/wiki/Convergent_encryption)
- Direct ways through routers: [Trautwein et al., 2025](https://arxiv.org/abs/2510.27500), abstract (70 % ± 7.1 % for the step itself; TCP and QUIC
  statistically indistinguishable)
- Tailscale: [IP and DNS addresses](https://tailscale.com/docs/concepts/ip-and-dns-addresses)
- RFC 6598 (shared address space), RFC 8446 (TLS 1.3), RFC 8785 (canonical JSON), RFC 9162 (Merkle trees), RFC 9293 (TCP)
