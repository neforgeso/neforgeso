---
title: Books in EPUB
nav_order: 3
---

# Books in EPUB

Books are kept as EPUB, and in fifty years a program nobody has written yet has to be able to show them, without a server that is long gone. So
`nefo add` takes in only books that keep a strict profile: **[EPUB 3.3](https://www.w3.org/TR/epub-33/) and the seven rules below.** It names every place that breaks one, with
file and line, and it never changes a file. The profile is no part of [the protocol](protocol.md); a catalogue may ask for it.

It is no protection for readers. A program that shows books has to keep scripts and the network shut itself, whatever a catalogue says.

## The rules

1. **Archive.** `mimetype` comes first and is not compressed; files are stored or deflated, without ZIP64. Nothing is encrypted, and no font is obfuscated. No path leads
   out of the book, and no two differ only in upper and lower case. `META-INF` holds only `container.xml`.
2. **Package.** EPUB 3, exactly one package, with identifier, title, language and the date of the last change, and with a table of contents (`nav`).
3. **Files.** What is in the archive is in the package's list, and the other way round. Allowed are the core media types without scripts: XHTML, CSS, GIF, JPEG, PNG, SVG, WebP,
   fonts, MP3, AAC, Opus, and SMIL for reading along. No video: EPUB has no core type for it. An old `toc.ncx` may stay and is not read.
4. **Order.** Every chapter is in the order of reading (`spine`), and only chapters in XHTML are. Every link inside the book leads to a file of it.
5. **Nothing runs.** No scripts and no attributes such as `onclick`, no forms, no `iframe`, `object`, `embed`, `canvas`, `video` or `base`, no links with `javascript:` or `data:`, no
   automatic forwarding, no `<?xml-stylesheet?>`.
6. **Nothing from elsewhere.** No picture, sound, style sheet or font is loaded from a server. Links to follow by hand may lead anywhere, and `<link rel="license">` and the
   like may say where something is.
7. **Clean XML.** Documents are well-formed and in UTF-8, style sheets in UTF-8, too. The only document type is `<!DOCTYPE html>`, and only `&amp;`, `&lt;`, `&gt;`, `&apos;` and
   `&quot;` are named entities: write `&#160;`, not `&nbsp;`. Processing instructions are skipped.

A book may have up to 256 MiB, 1 GiB unpacked, and 20,000 files. Pictures without a description (`alt`) and links to a place that is not in the file are only hints.

## If a book is refused

Whoever takes it in mends it first, for example in an EPUB editor, and then adds the new file. That file is the work: its hash is what the catalogue names.
So for a book from a source that builds its files anew from time to time, the sponsors have to agree on one file.

## Where the rules come from

They were tried on 2026-12-28 on 105 books. All 60 taken at random from Project Gutenberg, in twelve languages, keep them. Of the 45 samples of the
[EPUB 3 Community Group](https://github.com/IDPF/epub3-samples), which show off what EPUB can do, 21 do.

- **OPEN:** books from publishers and other programs than Project Gutenberg's have not been tried, nor have the results been compared with [EPUBCheck](https://www.w3.org/publishing/epubcheck/).
- **OPEN:** picture books whose pages are pictures or SVG instead of XHTML are refused by rule 4.
