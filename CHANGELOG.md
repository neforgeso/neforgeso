# Changelog

What changes from release to release, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), the versions [Semantic Versioning](https://semver.org) – before
1.0 a minor version (0.2) may break things, and says here what to do.

## [Unreleased]

### Added

- A draft of the protocol between nodes (`docs/protocol.md`), version 0.18: Tor, direct ways through routers and private networks from the start, and the findings of three reviews and a simulation worked in, and ten gaps closed that building the first program showed. New in 0.18, after a reader without any knowledge of it went through the text: what the ends of open branches held is kept, an entry of the log holds the signed state itself and is judged by the entries before it alone, so that a faulty one takes up no number and two with the same number never hold at once, it is written down when the end of a joined branch may be missing, a list has at most 10,000 states and can be shortened by a change of key, and `branches` also names ends that contradict nothing any more but may have lost a work. `nefo` does not do the last of these yet, nor does it go on naming works that a shortening left out. New in 0.17: no state is skipped or dropped, `earlier` only helps to fetch many at once. A folder can hand on a catalogue although the end of a branch joined before is missing. New in 0.16: a fault that shows without a missing object holds, and an entry changed on the way over a skipped resolution has the number of that one or a higher one. New in 0.15: a state that lost a work is none to go back to, nor is any after it until the work is there again, so after two changes of key that contradict each other all readers end at the same state once nothing is missing. New in 0.14: it makes no difference where a folder names a faulty resolution, also when states are missing or one branch has joined another, and it is written down which state a reader goes back to after a change of key. New in 0.13: a faulty resolution hides none of the branches it was to join. New in 0.12: two resolutions of the same contradiction do not overtake each other, a reader goes on to what all branches share, a change of key with a wrong last state does not count, and at most 100 branches are joined at once or kept in mind. New in 0.11: what a second reader, written from the text alone, had read differently. New in 0.10: which bytes are signed, and seven places where two programs could have acted differently – what a reader does with a faulty state, which values refuse one, what holds during a contradiction and how it is resolved, and that an old stick does not make a change of key final. New in 0.9: a change of key becomes final after 90 days, no entry gets lost when a contradiction is resolved, what a pledge covered stays covered, `states` tells of changes of key, and gateways tell nobody's address by themselves. The program below speaks the part of it that needs no network.
- `nefo`, a first program, without a network: a catalogue on one device (`init`, `add`, `publish`, `list`), copies in folders such as a stick (`copy`, `follow`), a check of every byte that finds damaged works (`check`), and a new key with the recovery code (`key change`; `--last` leaves out states a thief has signed; `key shorten` makes a list with many states short again and keeps all works, and with more than 1,000 states every change does). Early: later versions may not read its catalogues.
- `nefo add` checks books in EPUB against a strict profile (`docs/epub.md`): no scripts, nothing loaded from elsewhere, clean XML. It names every place that breaks a rule and changes no file. Smaller faults, such as an id given twice, are hints.
- `nefo serve` opens the library in the browser: all works with a search by title, author and language, what a catalogue says about their rights and where it comes from, and reading – books chapter by chapter with their contents, texts in Markdown (up to 1 MiB) as formatted pages, other texts as they are, everything else to save (`docs/reading.md`). Only this device is answered, nothing in a book runs, and none is allowed to load anything from elsewhere. `nefo openapi` prints the interface behind it.
- Test cases for reading states of a catalogue (`crates/neforgeso-core/tests/vectors.json`), for programs written by others, too.

- `nefo publish --resolve` joins two versions of the own catalogue, as a restored backup makes them; readers take the joined state, whichever version they had. Until then, `nefo list` and the reading page mark works that only one version has as disputed, and `nefo copy` carries the other version to the stick, so that
  the keeper learns of it.

### Fixed

- A change of key whose `last` state has a wrong form stopped everybody who came new. It counts now.
- A reader whose last common state has faulty entries goes back to the good one before it, and no longer stops.
- After a change of key, whoever had a state it makes void goes back to the one the change names, also if the end of a branch joined before is missing, keeps that end in mind, and can hand on what it has then.
- A reader stood still if something was missing behind a state that was at fault or void anyway.
- A reader took one of two branches that go on from its state, if nobody had the entries of the other.
- Going back after a change of key took minutes with a long list. Each state is read and its signature checked once, and of the entries only what changed from one state to the next is read.
- A state to go back to was taken for good though its `resumes`, `keys` or `earlier` was wrong, if an end it names was missing.
- Where readers stood after two changes of key that contradict each other could depend on which one they heard of first, if states before them were at fault.
- An entry that names a later state than its own is a fault, also if the state before had the same.
- `nefo list` and the reading page called everything that holds a catalogue up "two versions, both signed". They now say what it is and what helps: a contradiction, a newer state that breaks a rule, a version that cannot be compared, works left out when versions were joined, or two changes of key. A change of key that does not count is shown, too. In the interface, `notices` takes the place of `contradiction`.
- The keeper could not repair a faulty state that went on from the library's own: `nefo publish` pointed to `--resolve`, and that failed. `nefo publish --resolve` now signs a state with the works of both. That also works if nobody can read the entries of the faulty one.
- After a second program was written from the protocol alone, before any release:
  - A thief with the recovery code alone could make their change of key final by showing the same stick again after 90 days.
  - `nefo copy` onto a prepared stick could leave the keeper's library waiting for a change of key that was only on that stick. Then not even `nefo key change` worked.
  - A damaged copy that is newer than the library is not set back, also if one of its older states is missing.
  - One faulty state no longer shuts out everybody who comes new: the newest good one before it is taken, and `nefo` says so. A fault in the chain of states no longer ends a list for ever.
  - Many branches of a catalogue on one stick made every command slow, for ever and the more so the longer its history: what they share is read and checked once now.
  - A state that was refused because it breaks a rule is kept, and the list stands still until the keeper repairs it. `nefo` forgot it and took another state in its place, unlike those who had seen no fault in it.
  - `"in": "pt"` in the rights of a work counted as cleared, and `null` passed where a member may be missing.

- After an independent review of the first program, before any release:
  - A prepared stick could make `nefo copy` write over files elsewhere through links, or keep it waiting for ever at a pipe. Libraries with links are refused now.
  - Whoever has only the recovery code can no longer lock out the keeper: with the key and the old code, `nefo key change` beats their change, and `nefo follow` says loudly that the key was changed elsewhere.
  - A damaged signature, a lost list of keys or a pointer that was set back no longer lead to a second state with the same number. `nefo publish` checks everything as a reader would, before and after it signs.
  - A clock that was wrong once no longer stops a catalogue.
  - An interrupted copy, a damaged one, a contradiction or another damaged catalogue no longer keep the rest from being copied and mended.
  - The profile for books in EPUB is stricter: every program has to find the same files in the archive and the same text in a chapter, whether it reads XML or HTML, and style sheets are read as browsers do. Several ways to load something from elsewhere went unnoticed before.
- A stick with FAT that was pulled out in the middle of `nefo copy` could end up with an empty file where a folder belongs, and no later copy could finish it. `nefo copy` mends that now, and `nefo check` no longer calls a copy without any catalogue in order.
- On a stick with exFAT or FAT, macOS keeps a second file (`._…`) beside each. Those of a half-written file could stay behind when a copy broke off. The next `nefo copy` removes them.
- After a review of the reading page, before any release:
  - Books that break the profile are no longer shown by `nefo serve`, only handed out to be saved, as a copy from somebody else may bring books nobody checked.
  - A small book that unpacks to a large file no longer takes its size in memory again for every answer.
  - A damaged file that had grown could be handed out as if it were whole. The last part of a file is now sent only when all of it was right.
  - The profile for books takes sounds only from files of the book that are sounds. WebKit, the engine of Safari, loads what a list of sounds names, even if the list says it is a picture. An MP4 that says its sound is in another file is refused, too.
  - Tests with books made at random found five more ways around the profile, by things in an SVG, in a style sheet and in a `<meta>` that browsers read in another way. They are closed.
  - The profile for books allows no `<use>` in an SVG that shows something with another `<use>` in it. Nested, a few lines froze the browser.
  - Errors in the browser no longer name the folder of the library.
  - Connections that say nothing are ended after ten seconds. Before, enough of them kept everybody else out.
  - Links out of a book, of every kind, first lead to a page that says where they go. Before, some told the other side which book they were in, some could lie about where they lead, and Firefox connected to the other side as soon as the pointer was over one.
