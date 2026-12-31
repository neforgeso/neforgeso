---
title: Reading
nav_order: 4
---

# Reading

`nefo serve` opens the library in the browser, by default at `http://127.0.0.1:18742/`, until Ctrl-C ends it. It shows all works of every catalogue on the device, with a
search by title, author and language; for each work what the catalogues say about its rights and where they come from; and it lets you read. Books in EPUB come chapter by
chapter with their table of contents, texts in Markdown up to 1 MiB as a formatted page, other texts as they are, and everything else can be saved. Taking works in and publishing stay with the commands. `nefo serve` writes nothing
and needs no key, so other commands work meanwhile.

`--port` takes another port (0: any that is free), `--no-browser` only prints the address.

## What it protects

- **Only this device is asked.** The server listens on `127.0.0.1` alone.
- **Other websites learn nothing.** A page open in the same browser could try to find out which books are here. Requests from other sites, and those under another name than
  `127.0.0.1` or `localhost`, are refused.
- **Books are strangers' work.** A catalogue of somebody else may hold books that break [the profile](epub.md). They are not shown, only handed out to be saved: a browser cannot be kept from
  everything they might do. Those that keep it are shown in a frame that runs no script and sends no form, and every answer tells the browser to load nothing from elsewhere. HTML that is a work of its own, or stands in a text in Markdown, is shown as its source. Links out of a book open in a new window, only
  when you follow them.
- **Damage is said.** A book is checked against its hash before it is opened. A longer file is checked while it is sent; if it is damaged, the answer breaks off.

## What it does not protect

- **Others on the same device.** There is no login: while `nefo serve` runs, every program and every user of the device can read the library.
- **The browser's memory.** neforgeso notes nothing about what you read. The browser does, in its history, with titles and chapters. A private window keeps none.
- **The browser itself.** That nothing runs and nothing is loaded is up to it. It has been tried with one built on Chromium; Firefox and Safari are **OPEN**.

## The interface

What the web app uses is there for programs, too: `/api/v1/openapi.json`, the same as
[api/openapi.json](https://github.com/neforgeso/neforgeso/blob/main/api/openapi.json). Before 1.0 it may change.
