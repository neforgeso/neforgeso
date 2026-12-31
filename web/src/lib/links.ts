// SPDX-License-Identifier: AGPL-3.0-or-later
// Links in a book are a stranger's. The server leads those that go outside to `/leave` (`way_out` in neforgeso-epub), so
// that nobody out there hears of a reader who only moves the pointer; here they get a window of their own, and are made to
// say where they really lead.

const XLINK = "http://www.w3.org/1999/xlink";
const LEAVE = "/leave";

/** Everything a reader can follow: in HTML, in SVG (also with `xlink:href`) and in MathML. */
export const LINKS = "a, area, math, math *";

/** The address outside that a page at `/leave` is about; none for any other, and for those that nobody may be sent to. */
export function outside(at: URL): URL | undefined {
  if (at.pathname !== LEAVE) return;
  try {
    const to = new URL(decodeURIComponent(at.hash.slice(1)));
    if (["http:", "https:", "mailto:"].includes(to.protocol)) return to;
  } catch {
    // No address.
  }
}

/** Settles one link on the page at `from`. `inside` is where the files of the book begin; none for a text on its own. */
export function settle(link: Element, from: string, inside?: string) {
  const to = link.getAttribute("href") ?? link.getAttributeNS(XLINK, "href");
  if (to == null) return;
  for (const name of ["target", "rel", "ping", "referrerpolicy", "attributionsrc", "download"]) link.removeAttribute(name);
  const url = URL.canParse(to, from) ? new URL(to, from) : undefined;
  const here = new URL(from);
  if (url?.origin === here.origin) {
    if (inside && url.pathname.startsWith(inside)) return;
    if (url.pathname === here.pathname && url.search === here.search) return;
    const out = outside(url);
    if (out) {
      link.setAttribute("target", "_blank");
      link.setAttribute("rel", "noopener noreferrer");
      // The book may not say that it leads somewhere else.
      link.setAttribute("title", out.href);
      for (const one of link.querySelectorAll("[title]")) one.removeAttribute("title");
      return;
    }
  }
  // There is nothing here that it could lead to.
  link.removeAttribute("href");
  link.removeAttributeNS(XLINK, "href");
}
