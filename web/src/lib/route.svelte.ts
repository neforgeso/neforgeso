// SPDX-License-Identifier: AGPL-3.0-or-later
// Where the user is: `/`, `/leave#<address outside>`, `/work/<id>`, or `/work/<id>/<file>?at=<place in the book>`. The address holds everything, so
// nothing about what is read is kept anywhere else.

export interface Route {
  work?: string;
  file?: number;
  /** On the way out, to an address that `outside` reads. */
  leave?: boolean;
}

function read(): Route {
  const [first, work, file] = location.pathname.split("/").filter(Boolean).map(decode);
  if (first === "leave") return { leave: true };
  if (first !== "work" || !work) return {};
  return file !== undefined && /^\d{1,5}$/.test(file) ? { work, file: Number(file) } : { work };
}

function decode(part: string): string {
  try {
    return decodeURIComponent(part);
  } catch {
    return part;
  }
}

export const route = $state<{ now: Route }>({ now: read() });

addEventListener("popstate", () => {
  route.now = read();
});

export const workAddress = (work: string, file?: number) =>
  `/work/${encodeURIComponent(work)}${file === undefined ? "" : `/${file}`}`;

/** For links within the app: goes there without loading it again. */
export function go(event: MouseEvent & { currentTarget: HTMLAnchorElement }) {
  if (event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  event.preventDefault();
  history.pushState(null, "", event.currentTarget.href);
  route.now = read();
  scrollTo(0, 0);
}
