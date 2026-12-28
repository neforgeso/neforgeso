// SPDX-License-Identifier: AGPL-3.0-or-later
// How things are said to people.
import type { Work } from "./api";

export function size(bytes: number): string {
  if (bytes < 1000) return `${bytes} bytes`;
  const units = ["kB", "MB", "GB", "TB"];
  let value = bytes / 1000;
  let unit = 0;
  while (value >= 999.5 && unit < units.length - 1) {
    value /= 1000;
    unit += 1;
  }
  return `${value < 10 ? value.toFixed(1) : Math.round(value)} ${units[unit]}`;
}

function name(code: string, type: "language" | "region"): string {
  try {
    return new Intl.DisplayNames(["en"], { type }).of(code) ?? code;
  } catch {
    return code;
  }
}

export const language = (code: string) => name(code, "language");

/** What the catalogue has recorded; it is no legal advice. */
export function right(one: Work["rights"][number]): string {
  const what: Record<string, string> = {
    "public-domain": "public domain",
    consent: "shared with the consent of its authors",
    unknown: "unknown",
    licence: `licence ${one.licence ?? "without a name"}`,
  };
  const where = one.place === "*" ? "everywhere" : `in ${name(one.place, "region")}`;
  return `${what[one.status] ?? one.status} (${where})`;
}

export const stages: Record<string, string> = {
  machine: "read by a machine, not corrected",
  corrected: "corrected by hand",
  checked: "checked against the original",
};

/** Text to compare a search with: without case and accents. */
export const plain = (text: string) =>
  text
    .normalize("NFD")
    .replace(/\p{M}/gu, "")
    .toLowerCase();
