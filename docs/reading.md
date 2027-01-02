---
title: Reading
nav_order: 4
---

# Reading

`nefo serve` opens the library in the browser, by default at `http://127.0.0.1:18742/`, until Ctrl-C ends it. It shows all works of every catalogue on the device, with a
search by title, author and language; for each work what the catalogues say about its rights and where they come from; and it lets you read. Books in EPUB come chapter by
chapter with their table of contents, texts in Markdown up to 1 MiB as a formatted page, other texts as they are, and everything else can be saved. Taking works in and publishing stay with the commands. A book is unpacked in memory, up to 1 GiB of it; the last three stay there, or fewer if they are large. Books beyond
[the limits](epub.md#the-rules) can only be saved. `nefo serve` writes nothing
and needs no key, so other commands work meanwhile.

If something is the matter with a catalogue, the page says so above the works: two versions that contradict each other, a newer state that breaks a rule, a version that cannot be compared because parts of it are missing, works left out when versions were joined, or a change of its key that contradicts another one or does not count.
It says whether the catalogue stands still and what helps. `nefo list` says the same.

`--port` takes another port (0: any that is free), `--no-browser` only prints the address.

## What it protects

- **Only this device is asked.** The server listens on `127.0.0.1` alone.
- **Other websites learn nothing.** A page open in the same browser could try to find out which books are here. Requests from other sites, and those under another name than
  `127.0.0.1` or `localhost`, are refused. Browsers say from where a request comes (`Sec-Fetch-Site`). One that does not say it, as from an old browser or another program, is answered.
- **Books are strangers' work.** A catalogue of somebody else may hold books that break [the profile](epub.md). They are not shown, only handed out to be saved: a browser cannot be kept from
  everything they might do. Those that keep it are shown in a frame that runs no script and sends no form, and every answer tells the browser to load nothing from elsewhere. HTML that is a work of its own, or stands in a text in Markdown, is shown as its source. Links out of a book open a page of
  neforgeso that says where they lead; nobody outside is asked before you confirm it there. (Firefox connects to where a link leads as soon as the pointer is over it, and a whole chapter can be one link.)
- **Damage is said.** A book is checked against its hash before it is opened. A longer file is checked while it is sent; if it is damaged, the answer breaks off.

## What it does not protect

- **Others on the same device.** There is no login: while `nefo serve` runs, every program and every user of the device can read the library.
- **The browser's memory.** neforgeso notes nothing about what you read. The browser does, in its history, with titles and chapters. A private window keeps none.
- **The browser's patience.** A hostile book can still give the browser so much to draw that its tab no longer answers. Close the tab; the library and `nefo serve` are not affected.
- **The browser itself.** That nothing runs and nothing is loaded is up to it. It has been tried with more than 100 hostile books in Chromium 153, Firefox 155 and WebKit 26.6, the engine of Safari. Safari itself is **OPEN**.

## The interface

What the web app uses is there for programs, too: `/api/v1/openapi.json`, the same as
[api/openapi.json](https://github.com/neforgeso/neforgeso/blob/main/api/openapi.json). Before 1.0 it may change.
