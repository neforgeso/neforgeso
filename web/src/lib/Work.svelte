<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- A work: what the catalogues say about it, and its files. -->
<script lang="ts">
  import { fileAddress, files, words, type Catalogue, type Work } from "./api";
  import { go, workAddress } from "./route.svelte";
  import { language, right, size, stages } from "./show";

  let { id, said }: { id: string; said: { from: Catalogue; work: Work }[] } = $props();

  // The component is made anew for each work.
  // svelte-ignore state_referenced_locally
  const found = files(id);
</script>

<p><a href="/" onclick={go}>← All works</a></p>

{#each said.slice(0, 1) as { work }}
  <h1><bdi>{work.title}</bdi></h1>
  {#if work.by.length}<p class="by"><bdi>{work.by.join(", ")}</bdi></p>{/if}
{:else}
  <h1>A work no catalogue here lists</h1>
{/each}

{#await found}
  <p>Looking …</p>
{:then all}
  <ul class="files">
    {#each all as file, number}
      <li>
        {#if file.reading === "other"}
          <a class="button" href={fileAddress(id, number)} download>Save</a>
        {:else}
          <a class="button" href={workAddress(id, number)} onclick={go}>Read</a>
        {/if}
        <span><bdi>{file.path}</bdi> <span class="quiet">{size(file.size)}</span></span>
        {#if file.reading === "book"}<a class="quiet" href={fileAddress(id, number)} download>Save the book</a>{/if}
        {#if file.reading === "markdown"}<a class="quiet" href={fileAddress(id, number)} download={file.path}>Save the text</a>{/if}
      </li>
    {/each}
  </ul>
{:catch e}
  <p class="wrong" role="alert">{words(e)}</p>
{/await}

{#each said as { from, work }}
  <section>
    <h2>In the catalogue <bdi>{from.name}</bdi></h2>
    {#if work.removed}<p class="wrong">The catalogue has marked this work as removed.</p>{/if}
    {#if work.disputed}<p class="wrong">Disputed: another version of this catalogue, signed as well, does not have this work, as far as can be told here. It can be read as before.</p>{/if}
    <dl>
      {#if said.length > 1}<dt>Title</dt><dd><bdi>{work.title}</bdi></dd>{/if}
      {#if work.lang.length}<dt>Language</dt><dd>{work.lang.map(language).join(", ")}</dd>{/if}
      {#if work.made}<dt>Made</dt><dd><bdi>{work.made}</bdi></dd>{/if}
      <dt>Rights</dt>
      <dd>
        {#each work.rights as one}<div>{right(one)}</div>{:else}nothing recorded{/each}
      </dd>
      {#if work.stage}<dt>Text</dt><dd>{stages[work.stage] ?? work.stage}</dd>{/if}
      <dt>Catalogue</dt>
      <dd>
        {from.own ? "kept on this device" : "taken over from others"}{from.state ? `, state ${from.state}` : ""}{from.signed
          ? ` of ${new Date(from.signed).toLocaleDateString()}`
          : ""}
      </dd>
    </dl>
  </section>
{/each}

<p class="quiet id">{id}</p>
