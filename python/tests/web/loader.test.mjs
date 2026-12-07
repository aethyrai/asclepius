import { test } from "node:test";
import assert from "node:assert/strict";
import { webModule } from "./_paths.mjs";
const { classify } = await webModule("loader.js");
const enc = (o) => new TextEncoder().encode(typeof o === "string" ? o : JSON.stringify(o));

test("classify keeps the bytes of the attestation and the CBOM as read", () => {
  const att = enc('{"type": "pq-readiness-attestation", "subject": {}}\n');
  const cbom = enc('{"bomFormat": "CycloneDX"}');
  const got = classify([enc({ findings: [] }), att, cbom, enc({ type: "pq-migration-plan" }), enc("not json")]);
  assert.deepEqual(got.results, { findings: [] });
  assert.equal(got.attestationBytes, att);
  assert.equal(got.cbomBytes, cbom);
  assert.equal(got.migration.type, "pq-migration-plan");
});

test("classify ignores files that are not an output of the tool", () => {
  const got = classify([enc("[1, 2]"), enc("{}"), new Uint8Array([0xff, 0xfe])]);
  assert.deepEqual(got, { results: null, attestation: null, attestationBytes: null, cbomBytes: null, migration: null, problems: [] });
});

// ---- merging a drop with what the page holds ----
const { mergeLoad } = await webModule("loader.js");
const EMPTY = { results: null, attestation: null, attestationBytes: null, cbomBytes: null, migration: null };
const ATT = { type: "pq-readiness-attestation", subject: {}, findings: [{ category: "quantum-safe", detail: "ML-KEM (a) — x", location: "a.py:1" }, { category: "quantum-safe", detail: "ML-KEM (b) — y", location: "b.py:2" }] };

test("a drop onto the sample keeps nothing of the sample", () => {
  const sample = { source: "sample", parts: { ...EMPTY, results: { findings: [] }, attestation: { subject: { path: "quantum-estate" } }, migration: { type: "pq-migration-plan" } } };
  const p = mergeLoad(sample, { ...EMPTY, results: { findings: [1] } });
  assert.equal(p.attestation, null);
  assert.equal(p.migration, null);
  assert.deepEqual(p.results, { findings: [1] });
});

test("an attestation alone gives its own findings, each with its detail, and no second file to compare", () => {
  const p = mergeLoad({ source: "loaded", parts: EMPTY }, { ...EMPTY, attestation: ATT, attestationBytes: new Uint8Array([1]) });
  assert.equal(p.reconstructed, true);
  assert.deepEqual(p.results.findings.map((f) => f.detail), ["ML-KEM (a) — x", "ML-KEM (b) — y"]);
});

test("a later drop of only the CBOM keeps the reconstructed state", () => {
  const first = mergeLoad({ source: "loaded", parts: EMPTY }, { ...EMPTY, attestation: ATT });
  const p = mergeLoad({ source: "loaded", parts: first }, { ...EMPTY, cbomBytes: new Uint8Array([2]) });
  assert.equal(p.reconstructed, true);
  assert.equal(p.attestation, ATT);
});

test("a new attestation drops a CBOM that belonged to the one before", () => {
  const first = mergeLoad({ source: "loaded", parts: EMPTY }, { ...EMPTY, attestation: ATT, cbomBytes: new Uint8Array([3]) });
  const p = mergeLoad({ source: "loaded", parts: first }, { ...EMPTY, attestation: { ...ATT } });
  assert.equal(p.cbomBytes, null);
});

// ---- the served files: the sample is all or nothing ----
const { servedParts, problemOf } = await webModule("loader.js");
const ok200 = (name, obj) => ({ name, status: 200, bytes: enc(obj) });
const none = (name) => ({ name, status: 404, bytes: null });
const ATT2 = { type: "pq-readiness-attestation", subject: { path: "t" }, findings: [{ category: "quantum-safe", detail: "ML-KEM — x", location: "a.py:1" }] };

test("no served results.json and no attestation: the sample", () => {
  const s = servedParts([none("results.json"), none("attestation.json"), none("attestation.cbom.json"), none("migration.json")]);
  assert.equal(s.useSample, true);
  assert.deepEqual(s.problems, []);
});

test("an attestation alone is shown, with the inventory from its findings", () => {
  const s = servedParts([none("results.json"), ok200("attestation.json", ATT2), none("migration.json")]);
  assert.equal(s.useSample, false);
  assert.equal(s.parts.attestation.subject.path, "t");
  assert.equal(s.parts.reconstructed, true);
  assert.equal(s.parts.results.findings.length, 1);
});

test("a served file that cannot be used is named with the reason, and no sample shows", () => {
  const bad = { findings: [{ category: "quantum-vulnerable", detail: { m: 1 }, location: ["x"] }, null, 3] };
  const s = servedParts([ok200("results.json", bad), ok200("attestation.json", ATT2)]);
  assert.equal(s.useSample, false);
  assert.deepEqual(s.parts.results.findings, ATT2.findings);   // the inventory comes from the attestation, said so
  assert.equal(s.parts.reconstructed, true);
  assert.equal(s.problems[0].file, "results.json");
  assert.match(s.problems[0].reason, /finding 1: detail is not text/);
});

test("a served file that is not JSON is named", () => {
  const s = servedParts([{ name: "results.json", status: 200, bytes: enc("{not json") }, none("attestation.json")]);
  assert.equal(s.useSample, false);
  assert.equal(s.parts, null);
  assert.match(s.problems[0].reason, /not JSON/);
});

test("problemOf checks the shape that the page needs", () => {
  assert.equal(problemOf("results", { findings: [] }), null);
  assert.match(problemOf("results", { findings: {} }), /findings is not a list/);
  assert.match(problemOf("results", { findings: [], coverage: { suppressed_lines: "x" } }), /coverage.suppressed_lines/);
  assert.match(problemOf("attestation", { type: "pq-readiness-attestation", subject: [] , findings: [] }), /subject is not an object/);
  assert.equal(problemOf("attestation", ATT2), null);
});

test("a dropped file that cannot be used is named, not shown in part", () => {
  const got = classify([enc({ findings: [{ category: "quantum-vulnerable", detail: { m: 1 }, location: "a" }] })]);
  assert.equal(got.results, null);
  assert.equal(got.problems[0].file, "results.json");
  assert.match(got.problems[0].reason, /detail is not text/);
});
