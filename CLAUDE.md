# CLAUDE.md – neforgeso

Rules for working in this repository. This file is public: nothing personal goes here.

## What this is

neforgeso – the library that does not forget. A falkOSS project.
Why is in the [whitepaper](https://github.com/neforgeso/whitepaper), the design in `docs/design.md`, the steps in `docs/roadmap.md`, the protocol between nodes in `docs/protocol.md` (draft).
The code is the first cut of a node: one device and copies in folders, no network.

| Crate | What |
|---|---|
| `neforgeso-core` | the protocol without files and network: works, catalogues, states, keys, the rules for following |
| `neforgeso-epub` | the strict profile for books (`docs/epub.md`) |
| `neforgeso-store` | the folder of the protocol (8.1) |
| `neforgeso-service` | every command and query; interfaces use only this one |
| `neforgeso-api` | the HTTP server of `nefo serve`: the interface, the files of books, who is answered (`guard.rs`) |
| `neforgeso-web` | the built web app from `web/`, embedded |
| `neforgeso` | the program `nefo` |

## Practices

The rules every falkOSS project follows are in
[falkoss/starterpack, docs/practices.md](https://github.com/falkoss/starterpack/blob/main/docs/practices.md), checked by
its `bin/check-project`. What this repository does differently goes into a section "Deviations from falkOSS practices"
here, one point per rule with its reason.

## Deviations from falkOSS practices

- **Licence of libraries:** the library with the protocol is AGPL-3.0-or-later, not MIT, so that changes to it stay open (maintainer, 2026-12-28).
  The protocol itself is described under CC BY 4.0, so others can write their own.

## Principles

- **Everything included:** one edition, every feature free; no paid tiers, licence keys or unlocks.
- **No telemetry.** Only connections that are technically needed or that users start themselves.

## Licences

- Everything here: **AGPL-3.0-or-later**, an SPDX header in every own source file; REUSE checked in CI.
- The documentation's text (`docs/**/*.md`) is **CC BY 4.0**.
- `docs/assets/`
  are copies from `neforgeso/brand` under CC BY-ND 4.0 – update them by copying, never edit them here.
- Code taken over from elsewhere keeps its licence and names its origin.

## Rules

- English in code, docs and commits; commits signed off (`git commit -s`).
- No personal data in tracked files (names, paths like `/Users/…`, hostnames, keys).
- Claims need a source; unverified statements are marked **OPEN**.
- No externally loaded fonts or scripts in anything web-based.
- What users notice goes into `CHANGELOG.md` under `[Unreleased]`, in the commit that changes it.

## Checks

- `cargo fmt --check`, `cargo clippy --locked --all-targets` and `cargo test --locked`; `cargo deny check`; `scripts/check-age.py` after a
  change of `Cargo.lock`.
- The web app, in `web/`: `pnpm check`, `pnpm test` and `pnpm build` (into `crates/neforgeso-web/web`, not committed). After a change of the interface
  `nefo openapi > api/openapi.json`, then `pnpm api`; a test and CI compare both.
- Books are strangers' work: whatever serves or shows them keeps `BOOK_POLICY`, the frame's `sandbox` without `allow-scripts`, and the checks in `guard.rs`.
- After a change of `neforgeso-epub`, a long run of its test with random books, in a release build: how, says the head of `crates/neforgeso-epub/tests/fuzz/main.rs`.
- Tests never touch the system's key store: `Secrets::Folder`, or `NEFO_KEYS` for the program.
- `crates/neforgeso-core/tests/vectors.json` is written by an ignored test (`write_vectors`), only when a case is added.
- Where the protocol leaves something open, the code says so in a comment with **OPEN**; `docs/protocol.md` changes only after consultation with the maintainer.
