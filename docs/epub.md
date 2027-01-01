---
title: Books in EPUB
nav_order: 3
---

# Books in EPUB

Books are kept as EPUB, and in fifty years a program nobody has written yet has to be able to show them, without a server that is long gone. So
`nefo add` takes in only books that keep a strict profile of **[EPUB 3.3](https://www.w3.org/TR/epub-33/): the seven rules below.** It names every place that breaks one, with
file and line, and it never changes a file. It does not check all else EPUB 3.3 asks for, such as which element of HTML may stand in which; [EPUBCheck](https://www.w3.org/publishing/epubcheck/) does (see the end). The profile is no part of [the protocol](protocol.md); a catalogue may ask for it.

It does not protect readers by itself. A program that shows books has to check them again, as a catalogue may not have done so, and to keep scripts and the network shut as well.

## The rules

1. **Archive.** `mimetype` comes first, is not compressed and holds exactly `application/epub+zip`; files are stored or deflated, without ZIP64. Every program has to
   find the same files: the directory and the headers at the files agree, there is one directory, nothing lies between the files, no file has a second name, and the archive
   has no comment at its end. Nothing is encrypted, and no font is obfuscated. No path, not even that of an empty folder, leads out of the book or is longer than 1,024 bytes,
   and no two differ only in upper and lower case. `META-INF` holds only `container.xml`.
2. **Package.** EPUB 3, exactly one package with one `metadata`, `manifest` and `spine`, all in their namespaces; with identifier, title, language and the date of the last
   change (`2026-01-31T12:00:00Z`), and with a table of contents (`nav`) that has entries.
3. **Files.** What is in the archive is in the package's list, and the other way round. Allowed are the core media types without scripts: XHTML, CSS, GIF, JPEG, PNG, SVG, WebP,
   fonts, MP3, AAC, Opus, and SMIL for reading along. The end of the name fits the type, and so do the first bytes of pictures, sounds and fonts. No video: EPUB has no core
   type for it. An old `toc.ncx` may stay and is not read.
4. **Order.** Every chapter is in the order of reading (`spine`), and only chapters in XHTML are. Every link inside the book leads to a chapter, picture, sound or font of it,
   never to the package or `toc.ncx`, and what is loaded as a style sheet is one.
5. **Nothing runs.** No scripts and no attributes such as `onclick`, no forms, no `iframe`, `object`, `embed`, `canvas`, `video` or `base`, no links with `javascript:` or `data:`, no
   automatic forwarding, no `<?xml-stylesheet?>`. In an SVG, no `<use>` shows something with another `<use>` in it: a few lines of that keep a browser busy for ever.
6. **Nothing from elsewhere.** No picture, sound, style sheet or font is loaded from a server, and CSS does not put together the address of one, as with `image-set(var(--x))`. A sound is a file of the book, not
   written into an address (`data:`), and an MP4 names no other file its sound is in.
   Links to follow by hand may lead anywhere, and `<link>` may say where something is, but only with words that load nothing, such as `license`.
7. **Clean XML.** Documents are well-formed and in UTF-8, style sheets in UTF-8, too. The only document type is `<!DOCTYPE html>`, and only `&amp;`, `&lt;`, `&gt;`, `&apos;` and
   `&quot;` are named entities: write `&#160;`, not `&nbsp;`. Processing instructions are skipped, but none may stand in a `<style>`. Chapters say the same when a program reads them as HTML:
   - names in lower case, and no `<title/>`, `<style/>` or `<noscript/>`: write `<title></title>`;
   - no comment that begins with `>`, and no `>` in a processing instruction or, outside of `<style>`, in a CDATA section;
   - no comments in `<title>`, `<style>` and `<noscript>`, and no elements in `<style>`;
   - `svg` and `math` in their own namespaces, everything else in that of what is around it, or with a prefix.

A book may have up to 256 MiB, 1 GiB unpacked, and 20,000 files; a document up to 64 MiB, a style sheet up to 16 MiB, and the name of a namespace up to 256 bytes.
Some things are only hints, and a book with them is taken all the same: a picture without a description (`alt`), a link to a place that is not in the file, a place named twice,
a language that is none (`german` instead of `de`), and a table of contents that is no list.

**Let [EPUBCheck](https://www.w3.org/publishing/epubcheck/) look at a book, too**, before it goes into a catalogue. It knows all of EPUB 3.3; this check knows what a book needs to be read
without a network and without programs. Neither replaces the other.

## If a book is refused

Whoever takes it in mends it first, for example in an EPUB editor, and then adds the new file. That file is the work: its hash is what the catalogue names.
So for a book from a source that builds its files anew from time to time, the sponsors have to agree on one file.

## Where the rules come from

They were tried on 2026-12-28 on 105 books. All 60 taken at random from Project Gutenberg, in twelve languages, keep them. Of the 45 samples of the
[EPUB 3 Community Group](https://github.com/IDPF/epub3-samples), which show off what EPUB can do, 20 do.
They were made stricter on the same day, after a review had found ways around them. That refused one more sample, whose file declared as a font does not begin like one.

On 2026-12-31 the check was tried with books made at random, and what it let pass was read with the parsers of Firefox and Servo and opened in Chromium, Firefox and
WebKit. That closed seven more ways around the rules. A short run of it is part of the tests (`crates/neforgeso-epub/tests/fuzz`).

On 2027-01-01 the same 105 books were compared with EPUBCheck 5.3.0. The two ask different questions, and a catalogue that wants both has to ask both:

| | EPUBCheck: valid | EPUBCheck: errors |
|---|---|---|
| keep the profile | 79 | 1, with an empty `<title>` |
| refused by the profile | 22: scripts, obfuscated fonts, pages without XHTML, files the package does not list and others | 3 |

Of 24 small books with one fault each, EPUBCheck found errors in 23; the profile refuses 4 of these. Three more are hints since then: a place named twice, a language that is none, a table of contents that is no list. It does not notice, for example, unknown elements or a broken style sheet.

- **OPEN:** books from publishers and other programs than Project Gutenberg's have not been tried.
- **OPEN:** picture books whose pages are pictures or SVG instead of XHTML are refused by rule 4.
