<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- A sentence of the server. What stands between backticks is a command. -->
<script lang="ts">
  let { text }: { text: string } = $props();
</script>

{#each text.split("`") as part, number}{#if number % 2}<code>{part}</code>{:else}{part}{/if}{/each}
