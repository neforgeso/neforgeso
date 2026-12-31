// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { test } from "node:test";
import { settle } from "../src/lib/links.ts";

const INSIDE = "/read/sha256%3Aab/0/";
const FROM = `http://127.0.0.1:18742${INSIDE}o/a%20b.xhtml`;

/** As much of an element as a link needs. */
class Link {
  constructor(attributes, children = []) {
    this.all = new Map(Object.entries(attributes));
    this.children = children;
  }
  getAttribute = (name) => this.all.get(name) ?? null;
  getAttributeNS = (_, name) => this.getAttribute(`xlink:${name}`);
  setAttribute = (name, value) => this.all.set(name, value);
  removeAttribute = (name) => this.all.delete(name);
  removeAttributeNS = (_, name) => this.all.delete(`xlink:${name}`);
  querySelectorAll = () => this.children;
}

function settled(attributes, inside = INSIDE) {
  const link = new Link(attributes);
  settle(link, FROM, inside);
  return Object.fromEntries(link.all);
}

const BAD = { target: "_top", rel: "opener", ping: "https://a.example/", referrerpolicy: "unsafe-url", title: "https://good.example/" };

test("links out open a window, tell nobody where they were, and say where they lead", () => {
  for (const [to, title] of [
    ["https://a.example/x", "https://a.example/x"],
    ["HTTP://a.example", "http://a.example/"],
    ["//a.example/x", "http://a.example/x"],
    ["\\\\a.example/x", "http://a.example/x"],
    ["ht\ttp://a.example/x", "http://a.example/x"],
    [" https://a.example/", "https://a.example/"],
    ["http://127.0.0.1:1/", "http://127.0.0.1:1/"],
    ["mailto:a@a.example", "mailto:a@a.example"],
  ]) {
    for (const name of ["href", "xlink:href"]) {
      const { [name]: kept, ...rest } = settled({ ...BAD, [name]: to });
      assert.equal(kept, to);
      assert.deepEqual(rest, { target: "_blank", rel: "noopener noreferrer", title }, to);
    }
  }
});

test("nothing in a link says that it leads elsewhere", () => {
  const inner = new Link({ title: "https://good.example/" });
  settle(new Link({ href: "https://a.example/" }, [inner]), FROM, INSIDE);
  assert.equal(inner.getAttribute("title"), null);
});

test("links inside the book stay in the frame", () => {
  for (const href of ["c.xhtml#x", "../p.png", "#x", ""]) {
    assert.deepEqual(settled({ href, target: "_blank", title: "a" }), { href, title: "a" });
  }
});

test("links to anywhere else lead nowhere", () => {
  for (const href of ["/", "/api/v1/catalogues", "../../1/x", "javascript:alert(1)", "data:text/html,x", "file:///etc", "blob:x", "http://["]) {
    assert.deepEqual(settled({ href }), {}, href);
    assert.deepEqual(settled({ "xlink:href": href }), {}, href);
  }
  // A text on its own has no other files, but places.
  assert.deepEqual(settled({ href: "c.xhtml" }, ""), {});
  assert.deepEqual(settled({ href: "#x" }, ""), { href: "#x" });
});
