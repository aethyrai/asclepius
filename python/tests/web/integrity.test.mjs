import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, webcrypto } from "node:crypto";
import { webModule } from "./_paths.mjs";
const { sha256Hex, consistency } = await webModule("integrity.js");

test("hash of the bytes, full length", async () => {
  const bytes = new TextEncoder().encode('{"a": 1}\n');
  assert.equal(await sha256Hex(bytes, webcrypto.subtle), createHash("sha256").update(bytes).digest("hex"));
});

test("no subtle crypto gives null, never a pass", async () => {
  assert.equal(await sha256Hex(new Uint8Array([1]), undefined), null);
});

test("consistency: summary equals the findings", () => {
  const att = { summary: { quantum_vulnerable: 1 }, findings: [{ category: "quantum-vulnerable" }, { category: "quantum-safe" }] };
  assert.equal(consistency(att).ok, true);
});

test("consistency: a tampered count is a mismatch", () => {
  const att = { summary: { quantum_vulnerable: 3 }, findings: [{ category: "quantum-vulnerable" }] };
  const r = consistency(att);
  assert.equal(r.ok, false);
  assert.equal(r.mismatches.length, 1);
});

// ---- the CBOM, the counts of each category, and the two files ----
const { cbomCheck, crossCheck } = await webModule("integrity.js");
const F = (category, detail, location) => ({ category, detail, location });

test("consistency checks the count of each category", () => {
  const att = { summary: { quantum_vulnerable: 1, quantum_weakened: 2, quantum_safe: 0 },
    findings: [F("quantum-vulnerable", "a", "x:1"), F("quantum-weakened", "b", "x:2")] };
  const r = consistency(att);
  assert.equal(r.ok, false);
  assert.deepEqual(r.mismatches, [{ field: "quantum_weakened", stated: 2, found: 1 }]);
});

test("cbom hash match and mismatch", async () => {
  const bytes = new TextEncoder().encode('{"bomFormat": "CycloneDX"}\n');
  const hex = createHash("sha256").update(bytes).digest("hex");
  assert.deepEqual(await cbomCheck(bytes, { cbom: { sha256: "sha256:" + hex } }, webcrypto.subtle), { state: "match", hash: hex });
  assert.equal((await cbomCheck(bytes, { cbom: { sha256: "sha256:" + "0".repeat(64) } }, webcrypto.subtle)).state, "mismatch");
  assert.equal((await cbomCheck(null, { cbom: { sha256: "sha256:" + hex } }, webcrypto.subtle)).state, "absent");
  assert.equal((await cbomCheck(bytes, { cbom: { sha256: "sha256:" + hex } }, undefined)).state, "unavailable");
});

test("cross-file: the same findings are one scan", () => {
  const fs = [F("quantum-vulnerable", "RSA", "a.py:1")];
  assert.equal(crossCheck({ findings: fs }, { findings: fs }).ok, true);
});

test("one scan, two verdict rules is not a mismatch", () => {
  const res = { findings: [], clean: true, coverage: { suppressed_lines: { count: 2 } } };
  const att = { findings: [], quantum_ready: false, coverage: { suppressed_lines: { count: 2 } } };
  assert.equal(crossCheck(res, att).ok, true);
});

test("cross-file equal counts, other findings", () => {
  const r = crossCheck({ findings: [F("quantum-vulnerable", "RSA", "a.py:1")] }, { findings: [F("quantum-vulnerable", "RSA", "b.py:1")] });
  assert.equal(r.ok, false);
  assert.deepEqual(r.onlyInResults, ["quantum-vulnerable RSA a.py:1"]);
  assert.deepEqual(r.onlyInAttestation, ["quantum-vulnerable RSA b.py:1"]);
});

test("cross-file: a different rule pack is a mismatch", () => {
  const fs = [F("quantum-safe", "ML-KEM", "a.py:1")];
  const r = crossCheck({ findings: fs, pack_sha256: "sha256:aa" }, { findings: fs, pack: { sha256: "sha256:bb" } });
  assert.equal(r.ok, false);
  assert.equal(r.pack, "differs");
});

test("cross-file: nothing to compare without both files", () => {
  assert.equal(crossCheck(null, { findings: [] }), null);
  assert.equal(crossCheck({ findings: [] }, null), null);
});

test("an attestation that states no CBOM hash is not a mismatch", async () => {
  const bytes = new TextEncoder().encode('{"bomFormat": "CycloneDX"}');
  assert.equal((await cbomCheck(bytes, {}, webcrypto.subtle)).state, "not-stated");
  assert.equal((await cbomCheck(bytes, { cbom: {} }, webcrypto.subtle)).state, "not-stated");
});

test("findings that a policy set aside in results.json are not a second scan", () => {
  const both = [F("quantum-vulnerable", "RSA", "a.py:1")];
  const att = { findings: [...both, F("quantum-vulnerable", "EC", "b.py:1"), F("quantum-vulnerable", "EC", "c.py:1")] };
  const r = crossCheck({ findings: both, gating: { suppressed: 2 } }, att);
  assert.equal(r.ok, true);
  assert.equal(r.policyInfo, 2);
  assert.equal(crossCheck({ findings: both, gating: { suppressed: 1 } }, att).ok, false);   // more than the policy explains
});

test("a syntax-tree scan of the same tree: information, never silence, never a warning", () => {
  const att = { subject: { path: "/srv/projA" }, findings: [F("quantum-vulnerable", "RSA", "/srv/projA/app/a.py:2"), F("quantum-vulnerable", "RSA", "/srv/projA/app/a.py:3"), F("quantum-vulnerable", "RSA", "/srv/projA/app/b.go:2")] };
  const res = { ast_scan: true, findings: [F("quantum-vulnerable", "RSA", "/srv/projA/app/a.py:3"), F("quantum-vulnerable", "RSA", "/srv/projA/app/b.go:2")] };
  const r = crossCheck(res, att);
  assert.equal(r.ok, true);
  assert.equal(r.astInfo, 1);   // one finding differs, in a .py file of the same tree
});

test("ast_scan never explains another tree, an empty result, a non-.py file or another pack", () => {
  const att = { subject: { path: "/srv/projA" }, findings: [F("quantum-vulnerable", "RSA", "/srv/projA/app/a.py:2"), F("quantum-vulnerable", "RSA", "/srv/projA/app/b.py:9")] };
  // another tree, all Python
  assert.equal(crossCheck({ ast_scan: true, findings: [F("quantum-vulnerable", "RSA", "/home/x/projB/zzz/k.py:1"), F("quantum-vulnerable", "RSA", "/home/x/projB/zzz/m.py:5"), F("quantum-vulnerable", "RSA", "/home/x/projB/n.py:7")] }, att).ok, false);
  // an empty result
  assert.equal(crossCheck({ ast_scan: true, findings: [] }, att).ok, false);
  // same tree, but no differing file is on both sides
  assert.equal(crossCheck({ ast_scan: true, findings: [F("quantum-vulnerable", "RSA", "/srv/projA/app/c.py:1")] }, att).ok, false);
  // a difference outside .py
  const go = { subject: { path: "/srv/projA" }, findings: [F("quantum-vulnerable", "RSA", "/srv/projA/app/a.py:2"), F("quantum-vulnerable", "RSA", "/srv/projA/x.go:1")] };
  assert.equal(crossCheck({ ast_scan: true, findings: [F("quantum-vulnerable", "RSA", "/srv/projA/app/a.py:2")] }, go).ok, false);
  // the same findings, another pack
  const same = att.findings;
  assert.equal(crossCheck({ ast_scan: true, findings: same, pack_sha256: "sha256:aa" }, { ...att, pack: { sha256: "sha256:bb" } }).ok, false);
  // the same findings: no information, no warning
  const eq = crossCheck({ ast_scan: true, findings: same }, att);
  assert.equal(eq.ok, true);
  assert.equal(eq.astInfo, null);
  // without ast_scan, a .py difference is a difference
  assert.equal(crossCheck({ findings: [F("quantum-vulnerable", "RSA", "/srv/projA/app/a.py:2")] }, att).ok, false);
});

test("under the scanned path means whole segments, after . and .. are resolved", () => {
  const att = { subject: { path: "/srv/projA" }, findings: [F("quantum-vulnerable", "RSA", "/srv/projA/app/a.py:2"), F("quantum-vulnerable", "RSA", "/srv/projA/app/a.py:3")] };
  const base = [F("quantum-vulnerable", "RSA", "/srv/projA/app/a.py:3")];
  // a path that leaves the tree by ..
  assert.equal(crossCheck({ ast_scan: true, findings: [...base, F("quantum-vulnerable", "RSA", "/srv/projA/../other/x/z.py:2")] }, att).ok, false);
  // a sibling directory whose name starts with the same text
  assert.equal(crossCheck({ ast_scan: true, findings: [...base, F("quantum-vulnerable", "RSA", "/srv/projA2/app/a.py:1")] }, att).ok, false);
  // . and a harmless .. inside the tree are still inside
  assert.equal(crossCheck({ ast_scan: true, findings: [...base, F("quantum-vulnerable", "RSA", "/srv/projA/./app/x/../a.py:7")] }, att).ok, true);
});

test("a set-aside count explains the findings only in the attestation by equality, never silently", () => {
  const att = { findings: [F("quantum-vulnerable", "RSA", "a.py:1"), F("quantum-vulnerable", "EC", "b.py:2"), F("quantum-vulnerable", "EC", "c.py:3")] };
  // a real policy result: the two findings the policy set aside are exactly the two only in the attestation
  const real = crossCheck({ findings: [att.findings[0]], gating: { suppressed: 2 } }, att);
  assert.equal(real.ok, true);
  assert.equal(real.policyInfo, 2);
  // an empty result that claims more than the difference: a second scan
  assert.equal(crossCheck({ findings: [], gating: { suppressed: 999 } }, att).ok, false);
  // two of the findings and a claim of 50: a second scan
  assert.equal(crossCheck({ findings: att.findings.slice(0, 2), gating: { suppressed: 50 } }, att).ok, false);
  // fewer set aside than the difference: a second scan
  assert.equal(crossCheck({ findings: [att.findings[0]], gating: { suppressed: 1 } }, att).ok, false);
  // equal sets with a count: no difference to explain
  assert.equal(crossCheck({ findings: att.findings, gating: { suppressed: 4 } }, att).policyInfo, null);
});

test("a set-aside count that is not a whole number is not stated", () => {
  const att = { findings: [F("quantum-vulnerable", "RSA", "a.py:1"), F("quantum-vulnerable", "EC", "b.py:2")] };
  for (const bad of ["2", 2.5, -2, null, true, [2]]) {
    const r = crossCheck({ findings: [], gating: { suppressed: bad } }, att);
    assert.equal(r.ok, false, JSON.stringify(bad));
    assert.equal(r.policyInfo, null);
  }
});

// ---- the signing module that a statement names, as stated by the file ----
const { moduleStatement } = await webModule("integrity.js");
const { SIGNER_BUILDS } = await webModule("signer-builds.js");
const RELEASE = { name: "Go Cryptographic Module", version: "v1.26.0", build: "v1.26.0-cd900eea", certificate: "CMVP #5581",
  fips140_enabled: true, release: true, program: "asclepius-signer 0.2.0", platform: "linux/amd64" };
const stmt = (module) => ({ schema_version: "3", signer: module === undefined ? { algorithm: "ML-DSA-65" } : { algorithm: "ML-DSA-65", module } });

test("the list of builds of the page is the list of the tool", () => {
  assert.deepEqual(SIGNER_BUILDS.accepted, [{ build: "v1.26.0-cd900eea", certificate: "CMVP #5581" }]);
  assert.deepEqual(SIGNER_BUILDS.platforms, ["linux/amd64", "linux/arm64", "darwin/arm64"]);
});

test("a release statement: the module and its certificate, as stated", () => {
  const r = moduleStatement(stmt(RELEASE));
  assert.equal(r.state, "release");
  assert.match(r.summary, /^Go Cryptographic Module v1\.26\.0, build v1\.26\.0-cd900eea, certificate CMVP #5581$/);
  assert.deepEqual(r.fields.map(([k]) => k), ["name", "version", "build", "certificate", "fips140_enabled", "release", "program", "platform"]);
  assert.deepEqual(r.fields.find(([k]) => k === "platform"), ["platform", "linux/amd64"]);
});

test("a development statement names no certificate", () => {
  const r = moduleStatement(stmt({ ...RELEASE, release: false, certificate: null }));
  assert.equal(r.state, "development");
  assert.match(r.summary, /development build of the signer/);
  assert.doesNotMatch(r.summary, /CMVP/);
});

test("a build that this asclepius does not list is unknown", () => {
  for (const module of [{ ...RELEASE, build: "v1.26.0-00000000" }, { ...RELEASE, certificate: "CMVP #1" },
    { ...RELEASE, release: false }, { ...RELEASE, release: "true" }, { ...RELEASE, build: ["v1.26.0-cd900eea"] }, "a string", 7]) {
    const r = moduleStatement(stmt(module));
    assert.equal(r.state, "unknown", JSON.stringify(module));
    assert.match(r.summary, /^unknown/);
  }
});

test("a statement of an earlier format names no signing module", () => {
  for (const a of [{ schema_version: "2", signer: { algorithm: "ML-DSA-65" } }, { schema_version: "2" }, stmt(undefined), null]) {
    const r = moduleStatement(a);
    assert.equal(r.state, "none");
    assert.equal(r.summary, "this statement names no signing module");
    assert.deepEqual(r.fields, []);
  }
});

test("a hostile field is text, not markup, and has a bounded length", () => {
  const r = moduleStatement(stmt({ ...RELEASE, program: "<img src=x onerror=alert(1)>" + "x".repeat(500) }));
  const program = r.fields.find(([k]) => k === "program")[1];
  assert.ok(program.length <= 200);
  assert.equal(r.state, "unknown");
});

test("the page judges each module block of the shared table as the tool does", async () => {
  const { readFile } = await import("node:fs/promises");
  const cases = JSON.parse(await readFile(new URL("../fixtures/module-cases.json", import.meta.url), "utf8"));
  assert.ok(cases.length >= 27);
  for (const c of cases) assert.equal(moduleStatement(stmt(c.module)).state, c.state, c.case);
});
