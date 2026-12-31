<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- The way out of a book. The address stands here as text and behind a button, not as a link: some browsers connect to
where a link leads as soon as the pointer is over it. -->
<script lang="ts">
  import { outside } from "./links";

  const to = outside(new URL(location.href));
</script>

<h1>Out of the library</h1>
{#if to}
  <p>A link in the text leads to</p>
  <p class="outside"><bdi>{to.href}</bdi></p>
  <p>Whoever runs that place learns that you come, and from where in the network. neforgeso does not say what you read.</p>
  <button type="button" onclick={() => location.replace(to.href)}>Go there</button>
{:else}
  <p class="wrong" role="alert">This link leads nowhere.</p>
{/if}
