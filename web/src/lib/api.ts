// SPDX-License-Identifier: AGPL-3.0-or-later
// What `nefo serve` answers, typed from api/openapi.json (`pnpm api` writes api-types.ts), and the addresses it knows.
import type { components } from "./api-types";

export type Catalogue = components["schemas"]["Catalogue"];
export type Work = components["schemas"]["Work"];
export type WorkFile = components["schemas"]["File"];
export type Book = components["schemas"]["Book"];
export type Place = components["schemas"]["Place"];

async function get<T>(path: string): Promise<T> {
  let answer: Response;
  try {
    answer = await fetch(`/api/v1${path}`);
  } catch {
    throw new Error("neforgeso does not answer. Is `nefo serve` still running?");
  }
  const body = await answer.json();
  if (!answer.ok) throw new Error((body as components["schemas"]["Problem"]).error);
  return body as T;
}

export const catalogues = () => get<Catalogue[]>("/catalogues");
export const files = (work: string) => get<WorkFile[]>(`/works/${encodeURIComponent(work)}/files`);
export const book = (work: string, file: number) =>
  get<Book>(`/works/${encodeURIComponent(work)}/files/${file}/book`);

/** Where a file of a work is, as it is. */
export const fileAddress = (work: string, file: number) => `/files/${encodeURIComponent(work)}/${file}`;

/** Where a text in Markdown is, made into a page. */
export const pageAddress = (work: string, file: number) => `/pages/${encodeURIComponent(work)}/${file}`;

/** Where the files of a book are; their paths follow. */
export const bookAddress = (work: string, file: number) => `/read/${encodeURIComponent(work)}/${file}/`;

export const encodePath = (path: string) => path.split("/").map(encodeURIComponent).join("/");

/** What went wrong, in words. */
export const words = (e: unknown) => (e instanceof Error ? e.message : String(e));
