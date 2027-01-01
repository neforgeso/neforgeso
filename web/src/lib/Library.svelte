<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- The catalogues and their works, with a search. -->
<script lang="ts">
  import type { Catalogue, Work } from "./api";
  import { go, workAddress } from "./route.svelte";
  import { language, plain } from "./show";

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

{#each all.filter((one) => one.wrong || one.contradiction) as one (one.id)}
  <p class="wrong" role="alert">
    {#if one.wrong}
      The catalogue {one.name || one.id} is not in order: {one.wrong}
    {:else}
      There are two versions of the catalogue {one.name}, both signed. Until its keeper settles that, nothing new is taken
      over; what was here before is here still. Works that only one of them has are marked as disputed.
    {/if}
  </p>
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
