<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- A book, chapter by chapter, or a text. Its pages are strangers' work: the frame lets nothing run in them, and the
server allows them nothing from elsewhere (BOOK_POLICY in neforgeso-api). -->
<script lang="ts">
  import { tick, untrack } from "svelte";
  import { book, bookAddress, encodePath, fileAddress, files, pageAddress, words, type Book, type Place } from "./api";
  import { go, workAddress } from "./route.svelte";

  let { work, file, title }: { work: string; file: number; title: string } = $props();

  /** The look of pages that bring none: any rule of the book wins over these. The margin is around the whole page, as
   * on paper, since many books set that of their body as if a reader's own came on top. */
  const LOOK = `:where(html){box-sizing:border-box;max-width:40rem;margin:0 auto;padding:2rem 1.25rem 4rem;
      background:#fff;color:#14202b;font:1.1rem/1.6 Georgia,serif;overflow-wrap:break-word}
    :where(body){margin:0}
    :where(img,svg,video){max-width:100%;height:auto}`;
  const SIZES = [0.7, 0.8, 0.9, 1, 1.15, 1.3, 1.5, 1.75, 2];

  // The component is made anew for each file.
  const base = untrack(() => bookAddress(work, file));

  let opened = $state<Book>();
  let wrong = $state("");
  let start = $state("");
  let current = $state("");
  let frame = $state<HTMLIFrameElement>();
  let ready = $state(false);
  let list = $state(innerWidth > 900);
  let size = $state(SIZES.indexOf(1));

  /** The entry of the contents that was scrolled past last; several may be on one page. */
  let passed = $state(-1);

  const at = $derived(opened ? opened.order.indexOf(current) : -1);
  /** The entry of the contents the page belongs to: its own, or the last one before it. */
  const entry = $derived.by(() => {
    if (!opened) return -1;
    if (passed >= 0) return passed;
    const own = opened.contents.findIndex((one) => one.file === current);
    if (own >= 0 || at < 0) return own;
    const before = new Set(opened.order.slice(0, at));
    return opened.contents.findLastIndex((one) => one.file != null && before.has(one.file));
  });

  async function open() {
    const kind = (await files(work))[file]?.reading;
    if (kind === "text") {
      start = fileAddress(work, file);
    } else if (kind === "markdown") {
      start = pageAddress(work, file);
    } else if (kind === "book") {
      const found = await book(work, file);
      const [path = "", fragment] = (new URLSearchParams(location.search).get("at") ?? "").split("#");
      const known = found.order.includes(path) || found.contents.some((one) => one.file === path);
      start = known ? address(path, fragment) : address(found.order[0] ?? "");
      opened = found;
    } else {
      wrong = "This file cannot be read here. Go back to the work to save it.";
    }
  }
  // The contents follow what is read.
  $effect(() => {
    if (entry >= 0 && list) {
      tick().then(() => document.querySelector("#contents [aria-current]")?.scrollIntoView({ block: "nearest" }));
    }
  });

  untrack(open).catch((e) => (wrong = words(e)));

  const address = (path: string, fragment?: string | null) =>
    base + encodePath(path) + (fragment ? `#${fragment}` : "");

  function show(path: string | null | undefined, fragment?: string | null) {
    if (path) frame?.contentWindow?.location.assign(address(path, fragment));
  }

  function choose(event: MouseEvent, place: Place) {
    event.preventDefault();
    show(place.file, place.fragment);
    if (innerWidth <= 900) list = false;
  }

  /** A page is there, whether through a button here or a link in the book. */
  function loaded() {
    ready = true;
    const page = frame?.contentDocument;
    const place = frame?.contentWindow?.location;
    // Not ours, or the browser's own page for an error.
    if (!page || !place) return;
    if (place.pathname.startsWith(base)) {
      current = decodeURIComponent(place.pathname.slice(base.length));
      passed = -1;
      scrolled = -1;
      note(place.hash);
    }
    const look = page.createElementNS("http://www.w3.org/1999/xhtml", "style");
    look.textContent = LOOK;
    const head = page.querySelector("head");
    if (head) head.prepend(look);
    // The frame would refuse to go there: whoever follows a link out of the book gets a window for it.
    for (const link of page.querySelectorAll("a[href]")) {
      const to = link.getAttribute("href") ?? "";
      if (/^(https?|mailto):/i.test(to.trim())) {
        link.setAttribute("target", "_blank");
        link.setAttribute("rel", "noopener noreferrer");
        if (!link.hasAttribute("title")) link.setAttribute("title", to);
      } else if (!opened && !to.startsWith("#")) {
        // A text on its own: there is nothing here that another file's name could lead to.
        link.removeAttribute("href");
      }
    }
    scale();
  }

  /** The address says where one is, so that a reload or a bookmark leads back there. */
  function note(hash: string) {
    const now = new URL(location.href);
    now.searchParams.set("at", current + hash);
    if (now.href !== location.href) history.replaceState(null, "", now);
  }

  let scrolled = -1;

  // Looked at from here, now and then: in a frame without scripts, some browsers call no listeners either.
  $effect(() => {
    const timer = setInterval(() => {
      const page = frame?.contentDocument;
      const top = frame?.contentWindow?.scrollY ?? 0;
      if (!opened || !page || !ready || top === scrolled) return;
      scrolled = top;
      let last = -1;
      for (const [number, one] of opened.contents.entries()) {
        if (one.file !== current) continue;
        const target = one.fragment ? page.getElementById(one.fragment) : page.documentElement;
        if (target && target.getBoundingClientRect().top <= 48) last = number;
      }
      if (last === passed) return;
      passed = last;
      const fragment = opened.contents[last]?.fragment;
      note(fragment ? `#${fragment}` : "");
    }, 300);
    return () => clearInterval(timer);
  });

  function scale() {
    frame?.contentDocument?.documentElement.style.setProperty("zoom", String(SIZES[size]));
  }

  function change(by: number) {
    size = Math.min(Math.max(size + by, 0), SIZES.length - 1);
    scale();
  }
</script>

<div class="reader">
  <header>
    <a class="home" href={workAddress(work)} onclick={go} aria-label="Back to the work">←</a>
    {#if opened?.contents.length}
      <button type="button" aria-expanded={list} aria-controls="contents" onclick={() => (list = !list)}>Contents</button>
    {/if}
    <h1><bdi>{title}</bdi></h1>
    <div class="group">
      <button type="button" aria-label="Smaller text" disabled={size === 0} onclick={() => change(-1)}>A−</button>
      <button type="button" aria-label="Larger text" disabled={size === SIZES.length - 1} onclick={() => change(1)}>A+</button>
    </div>
  </header>
  <div class="middle">
    {#if opened?.contents.length && list}
      <nav id="contents" aria-label="Contents">
        <ol>
          {#each opened.contents as place, number}
            <li style:padding-inline-start="{Math.min(place.depth, 6)}rem">
              {#if place.file}
                <a
                  href={address(place.file, place.fragment)}
                  aria-current={number === entry ? "true" : undefined}
                  onclick={(event) => choose(event, place)}><bdi>{place.title}</bdi></a
                >
              {:else}
                <bdi>{place.title}</bdi>
              {/if}
            </li>
          {/each}
        </ol>
      </nav>
    {/if}
    {#if wrong}
      <p class="wrong" role="alert">{wrong}</p>
    {:else if start}
      <iframe
        bind:this={frame}
        src={start}
        {title}
        class:ready
        sandbox="allow-same-origin allow-popups allow-popups-to-escape-sandbox"
        referrerpolicy="no-referrer"
        onload={loaded}
      ></iframe>
    {:else}
      <p>Opening …</p>
    {/if}
  </div>
  {#if opened && opened.order.length > 1}
    <footer>
      <button type="button" disabled={at < 1} onclick={() => show(opened?.order[at - 1])}>← Back</button>
      <span class="quiet">{at < 0 ? "" : `${at + 1} of ${opened.order.length}`}</span>
      <button type="button" disabled={at < 0 || at === opened.order.length - 1} onclick={() => show(opened?.order[at + 1])}>
        Next →
      </button>
    </footer>
  {/if}
</div>
