<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  import { catalogues, words, type Catalogue } from "./lib/api";
  import { go, route } from "./lib/route.svelte";
  import Leave from "./lib/Leave.svelte";
  import Library from "./lib/Library.svelte";
  import Reader from "./lib/Reader.svelte";
  import Work from "./lib/Work.svelte";

  let all = $state<Catalogue[]>();
  let wrong = $state("");

  catalogues().then(
    (found) => (all = found),
    (e) => (wrong = words(e)),
  );

  const now = $derived(route.now);
  /** What the catalogues say about the work that is looked at. */
  const said = $derived(
    (all ?? []).flatMap((from) => from.works.filter((work) => work.id === now.work).map((work) => ({ from, work }))),
  );
  const title = $derived(said[0]?.work.title);
</script>

<svelte:head><title>{title ? `${title} – neforgeso` : "neforgeso"}</title></svelte:head>

{#if now.work && now.file !== undefined}
  {#key `${now.work}/${now.file}`}
    <Reader work={now.work} file={now.file} title={title ?? "Without a title"} />
  {/key}
{:else}
  <header>
    <a class="home" href="/" onclick={go}><img src="/favicon.svg" alt="" width="28" height="28" />neforgeso</a>
  </header>
  <main>
    {#if now.leave}
      <Leave />
    {:else if wrong}
      <p class="wrong" role="alert">{wrong}</p>
    {:else if !all}
      <p>Opening the library …</p>
    {:else if now.work}
      {#key now.work}<Work id={now.work} {said} />{/key}
    {:else}
      <Library {all} />
    {/if}
  </main>
{/if}
