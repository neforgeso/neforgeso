// SPDX-License-Identifier: AGPL-3.0-or-later
// The web app is built into the crate neforgeso-web, which embeds it. In development, `pnpm dev` serves it and passes
// everything else on to a `nefo serve` on its usual port, which answers only requests that name it.
import { svelte } from "@sveltejs/vite-plugin-svelte";
import { defineConfig } from "vite";

const nefo = { target: "http://127.0.0.1:18742", changeOrigin: true };

export default defineConfig({
  plugins: [svelte()],
  build: { outDir: "../crates/neforgeso-web/web", emptyOutDir: true, assetsInlineLimit: 0 },
  server: { proxy: { "/api": nefo, "/read": nefo, "/files": nefo } },
});
