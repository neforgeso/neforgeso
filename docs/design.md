---
title: Design
nav_order: 1.5
---

# Design

How the library is to work: the principles, and what follows from them. Why it is needed and what it wants to become is in the
[whitepaper](https://github.com/neforgeso/whitepaper); the messages between nodes are in [the protocol](protocol.md), the steps in
the [roadmap](roadmap.md).

The principles are decided; whether they hold in practice has yet to be tried. Little of it exists as software so far: `nefo` keeps a
signed catalogue with its works on one device, carries both on a stick, finds and mends damaged works, and lets you
[read](reading.md). There is no network yet, so no pledges, no checks between nodes and no log. Open questions are marked **OPEN**.

## 1. Principles

### 1.1 Rebuild instead of never fail

neforgeso is measured by one question: **can the library be rebuilt from what is left?** This is tried in public once a
year, without the help of those who started it: the catalogue as a whole, the works as a random sample. The result is published,
also when it fails.

For this, a node should hold more than files. Works, catalogue, reader and the source code belong together, so that a
single box is a small library of its own – also without the internet.

### 1.2 Decentralised storage, federated trust

Two questions are often mixed up: *who keeps the works?* and *who decides what is in the library?* neforgeso answers them
separately.

| | Form | Why |
|---|---|---|
| **Works** | packages that never change, named by their fingerprint | a copy can be checked without trusting whoever gave it to you |
| **Storage** | decentralised: volunteers give space | no operator is needed for the whole |
| **Catalogues** | federated: libraries and groups sign their own | choosing and describing is the work of people with a name |
| **Ways of delivery** | several, up to a stick passed from hand to hand | if one is blocked, others remain |

There is no central list of all books and no world-wide name for each. Two catalogues may disagree, and a reader may use
both. If a group parts ways with the others, the works stay the same for everyone, because their fingerprints do.

### 1.3 Keeping is the vote

**The network has no command to delete.** Everyone can remove their own copy, nobody that of someone else. A work stays as
long as many nodes want to keep it, or a few strong ones, such as a library or a foundation.

- Whoever keeps works says so in a signed **pledge** – for a whole shelf, never for a single title (section 1.8). It has no end date, but a period of notice of ninety days
  so that the network finds a replacement in time. Institutions may promise a fixed term on top. If a node simply
  disappears, the regular checks notice it.
- **One sponsor is enough:** a known operator who lists the work in a catalogue and keeps a copy of it. Otherwise what interests only a few would be missing: small
  languages, local history, inconvenient books.
- **Popularity only adds copies**; it never decides whether the minimum is kept. The minimum is **five
  copies** with operators who are known and independent of each other, in several countries. Large works such as scans, sound
  and film begin with **three**. The network aims at two more, **seven** and **five**: weeks can pass until a loss is noticed and made good, and
  the further copies bridge them. Anonymous nodes are welcome, but do not count. More countries matter as much as more copies: if all
  copies stand in countries that ban a book at the same time, it is gone. So they stand in at least three countries, and the aim is five. **OPEN:** whether these numbers are enough – a pilot has
  to show it.
- **Operators may refuse.** Nobody has to keep what they do not want to, or may not. The network then looks for someone else.

The limit is intended: if everyone gives up a work, it is gone. A library is what people want to keep.

### 1.4 As little agreement as possible

Works need no agreement: their fingerprint is their name. Catalogues and pledges are signed entries that can simply be
merged, in any order. Only a few things need an order that everyone sees, above all when a key is replaced or withdrawn. For
these there is a public log to which entries can only be added. Seven independent witnesses in different countries watch over
it, and five of them have to sign: two may fail or refuse, and the log goes on. The witnesses do not decide who is
right. They make sure that everyone sees the same.

This needs no coin and no mining. A blockchain is not ruled out as a technique, but so far no task has been found that needs
one. **OPEN:** who the witnesses are, and how they are replaced.

### 1.5 Text first

A scan shows how a book looked; the text is what most people want to read, search and have read aloud. Text is also far
smaller. The page images of one scanned edition of Goethe's *Faust* take 78.7 MB;[^faust-scan] another edition as an EPUB
takes 0.19 MB.[^faust-epub] Sixty books taken at random from Project Gutenberg have
0.43 MB on average,[^sample] so a million such books of text would fit on a disk of one terabyte. Picture
books, maps and sheet music save much less.

Three formats are enough for the written word:

- **EPUB for books**, an open format, in a strict form: no scripts, and nothing loaded from elsewhere. A PDF for printing can be made
  from it on the reader's own device.
- **Plain text for everything that is text already:** notes, articles, documentation, data, source code, whether it is written as
  Markdown, HTML, JSON or TOML. It is kept as it is. The reader sets only Markdown as a formatted page and shows all others as they
  are written. So an HTML file can be kept, but it is not run like a web page and loads nothing.
- **PDF/A where the layout matters,** as in journals, formulas and scores. It is a form of PDF made for keeping.

Everything else is converted beforehand.

Text is kept on as many nodes as possible. The scan is not thrown away. It is
the evidence and the text a copy of it, so fewer nodes keep the scan as well. Every text shows how far it can be trusted:
recognised by a machine, corrected, or checked twice.

**Other media are part of the plan.** What makes a work here – a package that never changes, a fingerprint, a record of its
rights, an entry in a catalogue – does not depend on what is inside. A recording of a dying language, a photograph or a
film can be kept like a book. What changes is the size: such works need at least three copies instead of five, with
operators who have the space. neforgeso stays a library that preserves works; it is not meant to become a streaming service.
**OPEN:** the formats for sound, images and film, and when they follow.

### 1.6 No state decides what may be read

What is allowed differs from country to country, and what is banned today may be taught in schools tomorrow. A ban is
therefore no reason for the library to give up a work. If it is forbidden in one country, operators there may have to do
without it; those elsewhere keep it, and the catalogues go on listing it. No government can have it removed for everyone.

**Authors matter more to us than nations.** neforgeso begins with works in the public domain, open access and free licences, and
asks for consent where a work is still protected. A banned author who wants to be read is welcome. Consent has to cover the
whole: turning a book into text, spreading it world-wide and keeping it for good, since hardly anything can be called back
from such a network. Copyright, too, differs between countries, so rights are recorded per country.

We can ask this only of the **official operators**: falkOSS, later the foundation, and the institutions that keep
works and catalogues in the name of neforgeso. They commit themselves to it. We cannot enforce it on everyone who uses the
protocol, and we do not want to. A protocol that could check permission would need someone who grants it, and whoever holds
that switch can be put under pressure. We stand for a free internet: the protocol is open to all, and shows what rights a
work is recorded with, but does not decide.

**Two things official catalogues never list,** whatever the law of a country says: depictions of the sexual abuse of children, and private data that
expose people against their will. Nothing else is on this list. A refusal goes into the public log with its reason, but without a word on
the content. No state's ban is such a reason.

With this freedom comes responsibility. All operators choose what they keep and answer for it themselves; no catalogue
and no operator decides for all. **OPEN:** what operators of nodes, and those who publish the software, are liable for in
Germany, the EU and the countries of a pilot; this needs legal advice before the first node runs.

### 1.7 Readers are not nodes

Whoever reads should not have to serve files to others, because that would reveal the reader's network address. The reader only reads,
unless someone decides otherwise. Search runs on the reader's own device, in a catalogue loaded as a whole, so that no server
is asked for a title.

This lowers a risk and does not remove it. It does not help if a device is seized or watched, nor against a complete shutdown
of the internet, when only the copies already in the country remain. Until the software has been reviewed independently,
neforgeso **promises no protection** to people in danger.

### 1.8 Nobody in danger has to carry the library

Copies can only be counted if it is known who keeps them. But a list that says who keeps which book is a danger wherever books are
forbidden. neforgeso answers this in two ways.

**Shelves instead of titles.** Operators pledge a whole shelf of at least 250 works. What stands on it is mixed by fingerprint, not
by content, so a pledge names no book. It can still be seen which catalogue they support. Where a catalogue has only a few works of a kind, such as
films, a shelf cannot hide them, and the software says so beforehand.

**Silent nodes.** Whoever cannot or does not want to be seen keeps works without saying so. A silent node publishes nothing and answers
no stranger, and every new node is silent until its operator decides otherwise. Its copies do not count towards the minimum: that is
carried by those who can stand up for it in the open. If they are lost one day, the library can come back from the
silent ones.

**What a silent node does show.** Whoever delivers works to it sees which shelf it fetches, and a state can run such a server itself.
So a silent node asks through Tor, a network that hides who is asking, or takes its works from a disk or a stick. A direct connection has to be chosen on
purpose.

This does not make anyone invisible. In some countries using Tor already draws attention, someone who watches enough of the network
can compare times and amounts, and a seized device can be searched. For people in serious danger, a stick passed from hand to hand is the
safest way.

### 1.9 Nobody owns it

At first falkOSS looks after protocol and software; later a foundation is to do so (**OPEN:** which one, and when). The
library must be able to go on without either. Specification and source code are open, and anyone may carry them on, also
against our opinion. Whom readers and operators follow is their choice, not a setting we control.

## 2. How it works

### 2.1 The parts

| Part | What it does | Who runs it |
|---|---|---|
| **Work** | one package: the files and a list of them, named by a fingerprint | – |
| **Catalogue** | signed entries: title, author, language, rights, and the fingerprint of the work | libraries, groups, anyone |
| **Node** | open: keeps shelves, signs pledges, checks others and is checked; silent: keeps works and publishes nothing | volunteers, institutions |
| **Log** | a public list to which entries can only be added | falkOSS at first; anyone can keep a copy |
| **Witness** | confirms that the log was only added to | seven independent bodies |
| **Reader** | finds and shows works on the reader's own device | everyone |

What describes a work is kept apart from the work. A wrong date in a catalogue can be corrected without changing the book. If
the text itself is corrected, the result is a new package that names the one before it; the old one stays.

### 2.2 The life of a work

1. **Preparing.** A sponsor makes a package of the work: a book as EPUB,[^epub] a plain text as it is, a scan as a package of its
   own that belongs to the text.
2. **Listing.** The sponsor adds it to a signed catalogue, with the rights per country, and keeps the first copy. The sponsor
   confirms this in public, so nobody becomes one without agreeing.
3. **Spreading.** Other nodes see that copies are missing, fetch the shelf on which the work stands, check the fingerprints and sign a pledge – until
   there are seven, or five for a large work.
4. **Checking.** Nodes test each other at regular intervals. Damaged copies are replaced from a good one.
5. **Leaving.** Whoever wants to give up a work gives notice. The copy still counts until the notice ends, while others
   already look for a replacement.

### 2.3 Nobody hands out the work

There is no central office that tells nodes what to keep. Catalogues and pledges are public signed entries, so every node
can see for itself which works have too few copies. Its operator sets how much space to give, which catalogues to support and
what to refuse. Within these limits the node picks shelves that are
short of copies, first those that lack another country or
another operator.

Two nodes may pick the same shelf at the same time. Then there is one copy too many for a while. If it stays that way, one of them may
leave early, so that the disks do not fill up with what is not needed.

**Who is known.** Two known operators vouch for a new one, and falkOSS talks to them in person; the first operators falkOSS takes in itself. Private
people agree that their name and country are on the list. The log, from which nothing can be removed, carries only an id. Nobody
can prove from afar that somebody really keeps what they pledge, so this care protects more than any test.

Whoever is in danger and wants to suggest a work does it through a person of trust in a safe place, who becomes the sponsor.

### 2.4 Checking and repairing

A node that says it keeps a work has to show it. Another node asks for parts chosen at random, so that a list of
fingerprints is not enough to answer. A copy that is damaged, incomplete or missing no longer counts, and the
search for a replacement begins. Nodes also check shelves they do not keep themselves; otherwise those who have room to help would
never learn of a loss. Some checks come from nodes that do not say who they are, so that nobody can pass every test and still refuse
the book to readers. Each work has its turn at least once a year.

This has a limit. A node could fetch the requested part from somewhere else, and nobody can prove from afar where a disk stands or
whom it belongs to. That is why only operators who are known count towards the minimum.

### 2.5 The log and its witnesses

Into the log goes only what everyone has to see in the same order: the current state of each catalogue, new and withdrawn
keys, new versions of the protocol, and every removal by an official operator, with its reason. Works and personal data of
readers never go into it.

A witness signs a new state only if it continues the last one that this witness signed. The technique is known from other public
logs, and an open specification exists.[^witness] A state is valid with five of seven signatures, so the log goes on when two
witnesses fail or refuse.

For two contradicting states to be signed, a dishonest operator of the log would need **three** dishonest witnesses. And this could not be undone
quietly: both states carry the signatures of these three, and whoever sees both holds the proof. Readers and nodes therefore compare the
states they have seen.

### 2.6 Finding and reading

The reader loads a catalogue as a whole and searches it on the device. At an estimated 1 KB per entry, a catalogue of a million
works takes about 1 GB, so it has to be available in parts as well, by language or field. **OPEN:** measured sizes, and whether
the search is fast enough on a phone.

Works can be loaded as whole shelves instead of one by one. That reveals less about what someone reads, but does not hide it
completely.

### 2.7 The node and the ways of delivery

neforgeso writes **a node of its own, in Rust**: one program that is to keep works, sign pledges, check other nodes, repair
copies and hand works on. It is not a layer on top of a file-sharing program, because counting, checking and replacing
copies is the heart of the library and has to work as one. The protocol between nodes is published, so that others can write
a node as well; a first draft is [here](protocol.md).

**One language, several roads.** What nodes say to each other is always the same: show me your catalogues and pledges, give me
this part of that work, prove that you still have it. How the messages travel can differ. If one road is blocked, the node takes
another, and since every package can be checked by its fingerprint, it does not matter which one it was.

| Road | What it is for | When |
|---|---|---|
| **HTTPS** | nodes that can be reached, and readers with nothing but a browser; looks like any other website, but is easy to block by name | pilot |
| **Peer-to-peer, direct** | node to node without a web server or a domain; the nodes know each other by their keys | pilot |
| **Through a gateway** | nodes behind a home router: they call out, and nothing has to be opened there; the gateway passes on what it cannot read | pilot |
| **Direct through routers** | two nodes behind home routers find a direct way, so that the gateway is relieved | pilot |
| **In a private network** | nodes that share a network such as Tailscale, Headscale or WireGuard reach each other directly | pilot |
| **Tor** | readers and silent nodes who must not be seen, and nodes without a domain | pilot |
| **A disk or a stick** | no network at all; one is enough to begin a new library | pilot |

Any node that can be reached may serve as a gateway, so that no single one becomes indispensable. Direct ways through routers will
not always work: in a large measurement of the technique in the IPFS network, about 70 % of the attempts succeeded once the
preparations had.[^nat] The gateway therefore stays as the way that always works.

Tor is not written anew, because people's safety rests on it: Arti, the implementation of the Tor Project in Rust, can be built into the node.[^arti] **OPEN:** whether it is ready
to offer nodes an address inside the Tor network; if not, they use the established Tor program for that.

Private networks are entered by hand, and neforgeso never needs one. Their addresses are never published.

A direct connection shows both sides the network address of the other. Nodes behind home routers therefore offer it only to operators they know. Operators should know this; readers are not nodes and take
no part in it (section 1.7).

The direct way through routers is written by us. Plain TCP is enough for it; in the measurement it worked as often as newer
techniques. The same rule holds for the whole node: what kernoid does not have, we write ourselves. Only what security rests on –
cryptography, TLS and Tor – comes from established libraries.

### 2.8 What it is built on

neforgeso uses kernoid, the common foundation of the falkOSS projects,[^kernoid] and adds what is missing there.

| Task | Building block | State |
|---|---|---|
| Keeping files under their fingerprint, checked on every read | `kernoid-blob` | exists |
| Signatures, also safe against future quantum computers | `kernoid-crypt` | exists |
| Time stamps and proofs that can be checked offline | `kernoid-proof` | exists |
| Peer-to-peer connections with a key exchange safe against future quantum computers | `kernoid-spaces` | a draft for closed groups, not reviewed yet; has to be opened for a public library |
| Connections through Tor | Arti, of the Tor Project | exists for asking; for being reachable **OPEN** |
| Search on the device | `kernoid-search` | exists; not tried with millions of entries |
| Works, signed catalogues, a folder such as a stick, reading | neforgeso | a first program |
| The node: one program in Rust that talks to others | neforgeso | missing |
| A machine that is a node from the first start | omaflake | foundation exists, recipe missing |
| Pledges, checking and repairing between nodes, the log and its witnesses | neforgeso | missing |

### 2.9 What happens if …

| … | then |
|---|---|
| a node disappears | its copies no longer count, and others replace them |
| a copy is damaged or forged | its fingerprint does not match, and it is replaced |
| a state bans a work | nodes in that country may drop it; others take over |
| the website and the domain are lost | nodes, catalogues and sticks go on working; new addresses are spread through them |
| falkOSS disappears | anyone can carry on with a copy of the log, the source code and the works |
| someone looks for the keepers of a banned book | they find the open nodes whose shelves it stands on, but no silent ones |
| someone runs a thousand false nodes | unknown nodes do not count towards the minimum |
| the internet is shut down | only what is already in the country can be read |
| every operator gives up a work | it is lost |

## 3. Open points

- OPEN: size of the yearly sample.
- OPEN: from what size a work counts as large (the draft of the protocol says 64 MiB).
- OPEN: which level of PDF/A; the profile for EPUB is [written down](epub.md).
- OPEN: liability of node operators (Germany, EU, countries of the pilot) – legal advice.
- OPEN: whether it helps or harms an operator before the law that nobody picks the single works on a shelf – legal advice.
- OPEN: personal data in works and requests for erasure (GDPR) in a network without a command to delete.
- OPEN: what official operators sign, and what follows if they break it.
- OPEN: number and size of the works in the public domain or under a free licence.
- OPEN: "a million books on one terabyte" rests on sixty books from one source; books from publishers have not been measured.
- OPEN: formats and order of other media; that they are to follow is decided.
- OPEN: whether Arti can offer onion services safely enough; its own guide still warned of serious problems when checked.

## Sources

[^faust-scan]: Internet Archive, scan with 234 pages, page images (JP2), size checked 2026-12-27: <https://archive.org/details/gri_33125008693323>
[^faust-epub]: Project Gutenberg, EPUB, size checked 2026-12-27: <https://www.gutenberg.org/ebooks/2229>
[^sample]: 60 books in EPUB in twelve languages, measured 2026-12-28: mean 0.43 MB (95 % interval of the sample 0.31 to 0.58), median 0.26, largest 3.26. The same books as in [the profile](epub.md#where-the-rules-come-from).
[^epub]: W3C, "EPUB 3.3", Recommendation of 13 January 2026, checked 2026-12-28: <https://www.w3.org/TR/epub-33/>
[^witness]: C2SP, "Transparency Log Cosignatures", checked 2026-12-28: <https://c2sp.org/tlog-cosignature>
[^nat]: D. Trautwein, C. Ihle, M. Schubotz, B. Gipp, "Challenging Tribal Knowledge – Large Scale Measurement Campaign on Decentralized NAT Traversal", 2025 (70 % ± 7.1 %, given a working relay and a known public address), checked 2026-12-28: <https://arxiv.org/abs/2510.27500>
[^arti]: The Tor Project, Arti 2.9.0 of 1 December 2026, checked 2026-12-28: <https://gitlab.torproject.org/tpo/core/arti>
[^kernoid]: kernoid, version 0.12, checked 2026-12-28: <https://github.com/kernoid/kernoid>
