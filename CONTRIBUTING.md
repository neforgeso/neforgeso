# Contributing to neforgeso

Thank you for helping. The rules for every neforgeso repository – sign-off, licences, everything included, no
telemetry – are in the [organisation's CONTRIBUTING.md](https://github.com/neforgeso/.github/blob/main/CONTRIBUTING.md).
This file adds how to work on this one.

Rust comes from `rust-toolchain.toml`. `cargo test` runs all tests, `cargo run -- --help` the program. To try it without touching your
own library or key store, name folders for both:

```bash
export NEFO_LIBRARY=/tmp/nefo/library NEFO_KEYS=/tmp/nefo/keys
```
