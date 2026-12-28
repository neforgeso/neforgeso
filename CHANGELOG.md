# Changelog

What changes from release to release, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), the versions [Semantic Versioning](https://semver.org) – before
1.0 a minor version (0.2) may break things, and says here what to do.

## [Unreleased]

### Added

- A draft of the protocol between nodes (`docs/protocol.md`), version 0.8: Tor, direct ways through routers and private networks from the start, and the findings of two reviews and a simulation worked in, and ten gaps closed that building the first program showed. The program below speaks the part of it that needs no network.
- `nefo`, a first program, without a network: a catalogue on one device (`init`, `add`, `publish`, `list`), copies in folders such as a stick (`copy`, `follow`), a check of every byte that finds damaged works (`check`), and a new key with the recovery code (`key change`). Early: later versions may not read its catalogues.
- `nefo add` checks books in EPUB against a strict profile (`docs/epub.md`): no scripts, nothing loaded from elsewhere, clean XML. It names every place that breaks a rule and changes no file.
- Test cases for reading states of a catalogue (`crates/neforgeso-core/tests/vectors.json`), for programs written by others, too.
