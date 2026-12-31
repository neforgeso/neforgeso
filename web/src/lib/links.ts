// SPDX-License-Identifier: AGPL-3.0-or-later
// Links in a book are a stranger's: where they lead is said, and nothing of the reader goes along.

const XLINK = "http://www.w3.org/1999/xlink";

/** Everything a reader can follow: in HTML, in SVG (also with `xlink:href`) and in MathML. */
export const LINKS = "a, area, math, math *";

/** Settles one link on the page at `from`. `inside` is where the files of the book begin; none for a text on its own. */
export function settle(link: Element, from: string, inside?: string) {
  const to = link.getAttribute("href") ?? link.getAttributeNS(XLINK, "href");
  if (to == null) return;
  // As the browser reads it: `//host`, and a scheme with a line break in it, lead out, too.
  const url = URL.canParse(to, from) ? new URL(to, from) : undefined;
  const here = new URL(from);
  for (const name of ["target", "rel", "ping", "referrerpolicy", "attributionsrc", "download"]) link.removeAttribute(name);
  if (url?.origin === here.origin) {
    if (inside && url.pathname.startsWith(inside)) return;
    if (url.pathname === here.pathname && url.search === here.search) return;
  } else if (url && ["http:", "https:", "mailto:"].includes(url.protocol)) {
    // The frame would refuse to go there: whoever follows a link out of the book gets a window for it.
    link.setAttribute("target", "_blank");
    link.setAttribute("rel", "noopener noreferrer");
    // The book may not say that it leads somewhere else.
    link.setAttribute("title", url.href);
    for (const one of link.querySelectorAll("[title]")) one.removeAttribute("title");
    return;
  }
  // There is nothing here that it could lead to.
  link.removeAttribute("href");
  link.removeAttributeNS(XLINK, "href");
}
