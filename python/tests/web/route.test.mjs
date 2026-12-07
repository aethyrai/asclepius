import { test } from "node:test";
import assert from "node:assert/strict";
import { webModule } from "./_paths.mjs";
const { parse, format, DEFAULTS } = await webModule("route.js");

test("empty address gives the defaults", () => {
  assert.deepEqual(parse(""), DEFAULTS);
  assert.deepEqual(DEFAULTS, { view: "overview", risk: "all", module: "ALL", all: false, item: null });
});

test("unknown keys and bad values give the defaults, never a throw", () => {
  assert.deepEqual(parse("#nope?risk=bad&all=7&x=1"), DEFAULTS);
  assert.deepEqual(parse("#exposure?%E0%A4%A"), { ...DEFAULTS, view: "exposure" });
});

test("known values are read", () => {
  assert.deepEqual(parse("#migration?risk=shor&module=tls-ingress&all=1&item=rsa"),
    { view: "migration", risk: "shor", module: "tls-ingress", all: true, item: "rsa" });
});

test("hostile values stay text", () => {
  const r = parse("#exposure?module=%3Cimg%20onerror%3Dx%3E&item=%22%23%26");
  assert.equal(r.module, "<img onerror=x>");
  assert.equal(r.item, "\"#&");
  assert.deepEqual(parse(format(r)), r);
});

test("format leaves defaults out and round-trips", () => {
  assert.equal(format(DEFAULTS), "#overview");
  const r = { view: "evidence", risk: "grover", module: "a b", all: true, item: "x" };
  assert.deepEqual(parse(format(r)), r);
});
