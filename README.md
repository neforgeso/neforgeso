# neforgeso

**The library that does not forget.** A [falkOSS](https://falkoss.org) project.

neforgeso is to be an open library that volunteers all over the world keep together, so that no single state, company or
operator can switch it off. This repository is for its software: a node in Rust that keeps works, checks other nodes and
replaces lost copies.

neforgeso is at its beginning: there is no release yet. A first draft describes
[the protocol between nodes](docs/protocol.md), and a first program, `nefo`, does the part of it that needs no network: it keeps a
signed catalogue with its works on one device, copies both to a stick, and takes them over and repairs them from there.
Books in EPUB have to keep [a strict profile](docs/epub.md): nothing in them runs, and nothing is loaded from elsewhere.
Why it is needed is in the [whitepaper](https://github.com/neforgeso/whitepaper), how it is to work in the [design](docs/design.md), the
steps in the [roadmap](docs/roadmap.md).
The documentation is at [neforgeso.dev](https://neforgeso.dev).

| Path | What |
|---|---|
| [crates/](crates/) | the software: the protocol, the folder, the commands and the program `nefo` |
| [web/](web/) | the web app of `nefo serve` – Svelte, embedded in the program |
| [api/openapi.json](api/openapi.json) | the interface of `nefo serve`, from the code (`nefo openapi`) |
| [docs/](docs/) | the documentation site – Jekyll, published by GitHub Actions |

The brand kit lives in its own repository, [neforgeso/brand](https://github.com/neforgeso/brand).

## Trying it

```bash
cargo run -- init "Village Library"
cargo run -- add faust.epub --title "Faust" --by "Johann Wolfgang von Goethe" --lang de --rights public-domain
cargo run -- publish
cargo run -- copy /path/to/stick
cargo run -- check /path/to/stick
cargo run -- serve
```

`serve` opens the library in the browser, [on this device only](docs/reading.md). It carries the web app, which is built first, with Node 26 and pnpm:

```bash
cd web && pnpm install --frozen-lockfile && pnpm build
```

Whoever gets the stick takes the catalogue in with `follow`. The program opens no connection to others. It is early: later versions may not read
the catalogues it makes, and until an independent review neforgeso promises nobody protection.

## The name

```
forgesi    Esperanto   → to forget
forgeso    Esperanto   → forgetting
ne + forgeso           → neforgeso
```

*neforgeso* is Esperanto. *Forgesi* is to forget, *forgeso* is forgetting, and *ne* is not: neforgeso is not
forgetting – what a library is for. The forget-me-not is called *neforgesumino*, which is why one blooms in the crown of
the tree in the logo. Say *ne-for-GE-so*, with a hard g as in *get*.

## Principles

- **Everything included** – one edition, every feature free; no paid tiers, licence keys or unlocks.
- **No telemetry** – only connections that are technically needed or that users start themselves.
- **In the open** – issues, plans, reviews and decisions happen in public.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md); what changed is in [CHANGELOG.md](CHANGELOG.md). Every commit is signed off under the
[Developer Certificate of Origin](https://developercertificate.org) (`git commit -s`); there is no CLA.

## Licence

[AGPL-3.0-or-later](LICENSES/AGPL-3.0-or-later.txt), an SPDX header in every source file ([REUSE](https://reuse.software)).
The documentation's text (`docs/`) is under [CC BY 4.0](LICENSES/CC-BY-4.0.txt).
The copies of the brand's artwork are under [CC BY-ND 4.0](LICENSES/CC-BY-ND-4.0.txt); the brand (name, logo, marks)
itself is not covered by any licence.

© 2026 falkOSS – Falcon Lake Open Source Software gUG (haftungsbeschränkt) i. G. and the neforgeso contributors
