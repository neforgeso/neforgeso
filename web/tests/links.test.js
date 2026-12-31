// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { test } from "node:test";
import { outside, settle } from "../src/lib/links.ts";

const INSIDE = "/read/sha256%3Aab/0/";
const HERE = "http://127.0.0.1:18742";
const FROM = `${HERE}${INSIDE}o/a%20b.xhtml`;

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

test("links out open a window and say where they lead, whatever the book says", () => {
  for (const [to, title] of [
    ["https%3A%2F%2Fa%2Eexample%2Fx%3Fa%26b", "https://a.example/x?a&b"],
    ["HTTP%3A%2F%2Fa%2Eexample", "http://a.example/"],
    ["https%3A%5C%2Fa%2Eexample", "https://a.example/"],
    ["mailto%3Aa%40a%2Eexample", "mailto:a@a.example"],
  ]) {
    for (const name of ["href", "xlink:href"]) {
      const inner = new Link({ title: "https://good.example/" });
      const link = new Link({ ...BAD, [name]: `/leave#${to}` }, [inner]);
      settle(link, FROM, INSIDE);
      assert.deepEqual(Object.fromEntries(link.all), { [name]: `/leave#${to}`, target: "_blank", rel: "noopener noreferrer", title });
      assert.equal(inner.getAttribute("title"), null);
    }
  }
});

test("links inside the book stay in the frame", () => {
  for (const href of ["c.xhtml#x", "../p.png", "#x", ""]) {
    assert.deepEqual(settled({ href, target: "_blank", title: "a" }), { href, title: "a" });
  }
});

test("links to anywhere else lead nowhere", () => {
  const elsewhere = ["/", "/api/v1/catalogues", "../../1/x", "javascript:alert(1)", "data:text/html,x", "file:///etc", "http://["];
  // Those the server has not led to `/leave`.
  const direct = ["https://a.example/", "//a.example/", "\\\\a.example", "ht\ttp://a.example/", "http://127.0.0.1:1/"];
  for (const href of [...elsewhere, ...direct, "/leave", "/leave#javascript%3Aalert(1)", "/leave#%", "/leave#x"]) {
    assert.deepEqual(settled({ href }), {}, href);
    assert.deepEqual(settled({ "xlink:href": href }), {}, href);
  }
  // A text on its own has no other files, but places.
  assert.deepEqual(settled({ href: "c.xhtml" }, ""), {});
  assert.deepEqual(settled({ href: "#x" }, ""), { href: "#x" });
});

test("nobody is sent to an address that runs or shows something here", () => {
  for (const to of ["javascript%3Aalert(1)", "data%3Atext%2Fhtml%2Cx", "file%3A%2F%2F%2Fetc", "blob%3Ax", ""]) {
    assert.equal(outside(new URL(`${HERE}/leave#${to}`)), undefined, to);
  }
  assert.equal(outside(new URL(`${HERE}/#https%3A%2F%2Fa.example`)), undefined);
});
