<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- The catalogues and their works, with a search. -->
<script lang="ts">
  import type { Catalogue, Work } from "./api";
  import { go, workAddress } from "./route.svelte";
  import { language, plain } from "./show";
  import Words from "./Words.svelte";

  let { all }: { all: Catalogue[] } = $props();

  /** So many works are listed at first; a browser gets slow with tens of thousands. */
  const STEP = 200;

  let search = $state("");
  let lang = $state("");
  let shown = $state(STEP);

  interface Row {
    work: Work;
    from: string[];
    text: string;
  }

  /** Each work once, whoever lists it, in the order of titles. */
  const rows = $derived.by(() => {
    const found = new Map<string, Row>();
    for (const one of all) {
      for (const work of one.works) {
        const row = found.get(work.id);
        const text = plain([work.title, ...work.by].join("\n"));
        if (row) {
          row.from.push(one.name);
          row.text += `\n${text}`;
        } else {
          found.set(work.id, { work, from: [one.name], text });
        }
      }
    }
    const order = new Intl.Collator(undefined, { numeric: true });
    return [...found.values()].sort((a, b) => order.compare(a.work.title, b.work.title));
  });
  const languages = $derived([...new Set(rows.flatMap((row) => row.work.lang))].sort());
  const asked = $derived(plain(search).split(/\s+/).filter(Boolean));
  const matches = $derived(
    rows.filter((row) => (!lang || row.work.lang.includes(lang)) && asked.every((word) => row.text.includes(word))),
  );

  const again = () => (shown = STEP);
</script>

{#each all.filter((one) => one.wrong || one.notices.length) as one (one.id)}
  <section class="notices" class:halted={one.wrong || one.notices.some((notice) => notice.stands_still)} role="status">
    <h2><bdi>{one.name || one.id}</bdi></h2>
    {#if one.wrong}<p>This catalogue is not in order and cannot be shown: <Words text={one.wrong} />.</p>{/if}
    {#each one.notices as notice}<p><Words text={notice.text} /></p>{/each}
    {#if one.works.some((work) => work.disputed)}
      <p>Works that another version may not have are marked as disputed. They can be read as before.</p>
    {/if}
  </section>
{/each}

{#if all.length === 0}
  <h1>No catalogue yet</h1>
  <p><code>nefo init</code> makes one, <code>nefo follow</code> takes one from a folder such as a stick.</p>
{:else}
  <h1>{all.length === 1 ? all[0]?.name || "Library" : "Library"}</h1>
  <form role="search" onsubmit={(event) => event.preventDefault()}>
    <input type="search" aria-label="Title or author" placeholder="Title or author" bind:value={search} oninput={again} />
    {#if languages.length > 1}
      <select aria-label="Language" bind:value={lang} onchange={again}>
        <option value="">All languages</option>
        {#each languages as code (code)}<option value={code}>{language(code)}</option>{/each}
      </select>
    {/if}
  </form>
  <p class="quiet" role="status">{matches.length} {matches.length === 1 ? "work" : "works"}</p>
  <ul class="works">
    {#each matches.slice(0, shown) as { work, from } (work.id)}
      <li>
        <a href={workAddress(work.id)} onclick={go}><bdi>{work.title}</bdi></a>
        {#if work.removed}<span class="mark">removed</span>{/if}
        {#if work.disputed}<span class="mark">disputed</span>{/if}
        <span class="quiet">
          <bdi>{work.by.join(", ")}</bdi>{#if work.made}{work.by.length ? ", " : ""}<bdi>{work.made}</bdi>{/if}
          {#if all.length > 1}– <bdi>{from.join(", ")}</bdi>{/if}
        </span>
      </li>
    {/each}
  </ul>
  {#if matches.length > shown}
    <button type="button" onclick={() => (shown += STEP)}>Show more</button>
  {/if}
{/if}
