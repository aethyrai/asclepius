import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";

import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const WEB = join(ROOT, "python", "src", "asclepius", "web");
const run = () => execFileSync("node", [join(ROOT, "scripts", "render-web-text.mjs"), WEB], { encoding: "utf8" });

test("prints one section per view with its visible text", () => {
  const out = run();
  for (const v of ["overview", "exposure", "migration", "evidence"]) assert.match(out, new RegExp(`^=== ${v} ===$`, "m"));
  assert.match(out, /^Overview$/m);
  assert.match(out, /^Exposure$/m);
  assert.match(out, /^Migration$/m);
  assert.match(out, /^Evidence$/m);
});

test("prints the detail panel of each primitive", () => {
  const out = run();
  assert.match(out, /^=== detail: .+ ===$/m);
  assert.match(out, /Inventory entry/);
});

test("output is deterministic", () => {
  assert.equal(run(), run());
});

test("the files given are the files rendered; an unknown option is an error", async () => {
  const { mkdtempSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const d = mkdtempSync(join(tmpdir(), "render-"));
  writeFileSync(join(d, "r.json"), JSON.stringify({ findings: [{ category: "quantum-vulnerable", detail: "RSA (Shor-breakable) — x", location: "zz-marker/a.py:1", relevance: "source" }] }));
  const out = execFileSync("node", [join(ROOT, "scripts", "render-web-text.mjs"), WEB, "--results", join(d, "r.json"), "--views", "exposure"], { encoding: "utf8" });
  assert.match(out, /zz-marker/);
  assert.throws(() => execFileSync("node", [join(ROOT, "scripts", "render-web-text.mjs"), WEB, "--nope"], { stdio: "pipe" }));
});

test("a foreign or malformed file renders as text, never a blank page", async () => {
  const { mkdtempSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const d = mkdtempSync(join(tmpdir(), "render-bad-"));
  // an in-toto statement: `subject` is a list of objects; `findings` is not a list
  writeFileSync(join(d, "a.json"), JSON.stringify({ subject: [{ name: "x", digest: { sha256: "ab" } }], signer: { algorithm: { odd: 1 } }, findings: { no: 1 }, controls: [{ framework: { a: 1 }, statement: ["s"] }] }));
  writeFileSync(join(d, "r.json"), JSON.stringify({ findings: [null, 3, { category: "quantum-vulnerable", detail: { d: 1 }, location: ["x"] }] }));
  const out = execFileSync("node", [join(ROOT, "scripts", "render-web-text.mjs"), WEB, "--results", join(d, "r.json"), "--attestation", join(d, "a.json")], { encoding: "utf8" });
  for (const v of ["overview", "exposure", "migration", "evidence"]) assert.match(out, new RegExp(`^=== ${v} ===$`, "m"));
  assert.doesNotMatch(out, /This file cannot be shown/);   // shown as text, not refused
  // a valid scan beside an attestation whose fields are objects: the old page threw a TypeError here
  writeFileSync(join(d, "r2.json"), JSON.stringify({ findings: [{ category: "quantum-vulnerable", detail: "RSA (x) — y", location: "a.py:1" }] }));
  writeFileSync(join(d, "a2.json"), JSON.stringify({ type: "pq-readiness-attestation", subject: { path: { x: 1 } }, findings: [], controls: [{ framework: { a: 1 }, statement: "s" }] }));
  const out2 = execFileSync("node", [join(ROOT, "scripts", "render-web-text.mjs"), WEB, "--results", join(d, "r2.json"), "--attestation", join(d, "a2.json"), "--views", "overview,evidence"], { encoding: "utf8" });
  assert.match(out2, /\[object Object\]/);
});
