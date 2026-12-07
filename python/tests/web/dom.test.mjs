import { test } from "node:test";
import assert from "node:assert/strict";
import { makeEnv, textLines, walk, Element } from "./fake-dom.mjs";
import { webModule } from "./_paths.mjs";
globalThis.document = makeEnv("").document;
const { el } = await webModule("dom.js");

test("text only: markup in a value is text", () => {
  const e = el("div", null, "<img src=x onerror=alert(1)>");
  assert.deepEqual(textLines(e), ["<img src=x onerror=alert(1)>"]);
  let tags = 0; walk(e, (n) => { if (n instanceof Element && n.tagName === "IMG") tags++; });
  assert.equal(tags, 0);
});

test("no html option: it is not a way to innerHTML", () => {
  const e = el("div", { html: "<b>x</b>" });
  assert.equal(e.childNodes.length, 0);
});

test("on* props become listeners, class becomes className", () => {
  let hit = 0;
  const e = el("button", { class: "a b", onClick: () => hit++ });
  e.click();
  assert.equal(hit, 1);
  assert.equal(e.className, "a b");
});

test("vars set CSS custom properties through the style API, never a style attribute", () => {
  const e = el("div", { vars: { "--w": "40%" } });
  assert.equal(e.style.getPropertyValue("--w"), "40%");
  assert.equal(e.getAttribute("style"), null);
});

test("an object from a file is text, never a crash", () => {
  const e = el("div", null, { x: 1 }, [7, { y: 2 }]);
  assert.deepEqual(textLines(e), ["[object Object]", "7", "[object Object]"]);
});
