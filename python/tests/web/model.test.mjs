import { test } from "node:test";
import assert from "node:assert/strict";
import { webModule } from "./_paths.mjs";
const { normalize, exposureOrder, relevanceOf, algoName, kindOf: kindOfFn } = await webModule("model.js");

const f = (category, detail, location, extra = {}) => ({ category, detail, location, ...extra });
const RSA = "RSA (Shor-breakable) — use ML-KEM for key exchange, ML-DSA for signatures";

test("findings with one primitive group into one asset", () => {
  const m = normalize({ findings: [f("quantum-vulnerable", RSA, "a/x.py:1"), f("quantum-vulnerable", RSA, "b/y.py:2")] }, null);
  assert.equal(m.assets.length, 1);
  assert.equal(m.assets[0].count, 2);
  assert.deepEqual(m.assets[0].moduleList, ["a", "b"]);
  assert.equal(m.counts.shor, 1);
});

test("relevance comes from the finding, else from the path", () => {
  assert.equal(relevanceOf(f("quantum-vulnerable", RSA, "tests/x.py:1", { relevance: "source" })), "source");
  assert.equal(relevanceOf(f("quantum-vulnerable", RSA, "tests/x.py:1")), "test");
  assert.equal(relevanceOf(f("quantum-vulnerable", "TLS: ssl_protocols", "etc/nginx.conf:3")), "settings");
});

test("exposure order: score first, then role, unscored last", () => {
  const a = (name, y, role) => ({ name, exposureYears: y, exposureRole: role });
  const out = exposureOrder([a("w", null, "unknown"), a("s", 3, "signature"), a("k", 3, "key-establishment"), a("hi", 9, "signature")]);
  assert.deepEqual(out.map((x) => x.name), ["hi", "k", "s", "w"]);
});

test("empty scan gives zero counts and no crash", () => {
  const m = normalize({ findings: [] }, null);
  assert.deepEqual([m.counts.shor, m.counts.grover, m.counts.safe, m.counts.dep], [0, 0, 0, 0]);
  assert.equal(m.transitionPct, 0);
  assert.equal(m.attestation, null);
});

test("no findings key at all is an empty scan", () => {
  assert.equal(normalize(null, null).assets.length, 0);
});

// ---- status, blockers, scope, order ----
const { coverageBlockers, statusOf } = await webModule("model.js");
const cov = (over = {}) => ({
  suppressed_lines: { count: 0, sample: [] }, templated_settings: { count: 0, sample: [] },
  unclassified_config_algorithms: { count: 0, sample: [], where: {} }, unreadable_paths: 0, unreadable_sample: [],
  settings: { files_read: 0, scanned: true, skipped_long_lines: 0, templated: 0, truncated: false, unreadable_files: 0 },
  archives_unexamined: 0, certificate_parser: "cryptography 49.0.0", excluded_classes: ["archive contents"], ...over,
});

test("exposure order is score, then role, then location", () => {
  const a = (name, y, role, loc) => ({ name, exposureYears: y, exposureRole: role, occurrences: [{ location: loc }] });
  const out = exposureOrder([a("b", 3, "signature", "z.py:1"), a("a", 3, "signature", "a.py:9"), a("k", 3, "key-establishment", "q.py:1")]);
  assert.deepEqual(out.map((x) => x.name), ["k", "a", "b"]);
});

test("legacy scope key: scope is not stated", () => {
  const m = normalize({ findings: [], scope: { unreadable_count: 1 } }, null);
  assert.equal(m.scopeStated, false);
  assert.equal(m.coverage, null);
});

test("coverage comes from the attestation first, then from the result", () => {
  const m1 = normalize({ findings: [], coverage: cov({ unreadable_paths: 2 }) }, null);
  assert.equal(m1.coverageSource, "results");
  const m2 = normalize({ findings: [], coverage: cov() }, { quantum_ready: true, coverage: cov(), summary: {} });
  assert.equal(m2.coverageSource, "attestation");
});

test("each coverage blocker is named with its count", () => {
  const cases = [
    [{ suppressed_lines: { count: 2, sample: ["a.py:1", "a.py:2"] } }, "suppressed", 2],
    [{ unclassified_config_algorithms: { count: 1, sample: ["foo"], where: {} } }, "unclassified", 1],
    [{ templated_settings: { count: 3, sample: [] } }, "templated", 3],
    [{ unreadable_paths: 4 }, "unreadable", 4],
    [{ settings: { ...cov().settings, skipped_long_lines: 5 } }, "long-lines", 5],
    [{ settings: { ...cov().settings, unreadable_files: 6 } }, "unreadable-settings", 6],
    [{ settings: { ...cov().settings, truncated: true } }, "truncated", 1],
  ];
  for (const [over, key, count] of cases) {
    const b = coverageBlockers(cov(over));
    assert.equal(b.length, 1, key);
    assert.equal(b[0].key, key);
    assert.equal(b[0].count, count);
  }
  assert.deepEqual(coverageBlockers(cov()), []);
  assert.deepEqual(coverageBlockers(null), []);
});

test("suppressed lines only: results clean:true, attestation not ready -> not certified", () => {
  const c = cov({ suppressed_lines: { count: 2, sample: ["a.py:1", "b.py:1"] } });
  const res = { findings: [], clean: true, coverage: c };
  const withAtt = statusOf(normalize(res, { quantum_ready: false, coverage: c, summary: { quantum_vulnerable: 0 } }));
  const without = statusOf(normalize(res, null));
  for (const s of [withAtt, without]) {
    assert.equal(s.word, "not-certified");
    assert.equal(s.blockers[0].key, "suppressed");
  }
  assert.equal(withAtt.source, "attestation");
  assert.equal(without.source, "results");
});

test("status: ready only when the attestation states it", () => {
  assert.equal(statusOf(normalize({ findings: [] }, { quantum_ready: true, summary: {} })).word, "ready");
  assert.equal(statusOf(normalize({ findings: [], coverage: cov() }, null)).word, "no-finding");
  const vuln = { findings: [{ category: "quantum-vulnerable", detail: RSA, location: "a.py:1" }] };
  assert.equal(statusOf(normalize(vuln, null)).word, "not-ready");
  assert.equal(statusOf(normalize({ findings: [] }, null)).word, "scope-not-stated");
});

test("each finding keeps its severity, ecosystem, pack and baseline status", () => {
  const m = normalize({ findings: [f("quantum-vulnerable", RSA, "a.py:1", { severity: "high", ecosystem: "pypi", pack_id: "pq-readiness", baseline_status: "new" })] }, null);
  const o = m.assets[0].occurrences[0];
  assert.deepEqual([o.severity, o.ecosystem, o.packId, o.baselineStatus], ["high", "pypi", "pq-readiness", "new"]);
});

test("a primitive name keeps its whole bracket", () => {
  assert.equal(algoName("Elliptic-curve crypto (ECDSA/ECDH/EC — Shor-breakable) — use ML-KEM / ML-DSA"), "Elliptic-curve crypto");
  assert.equal(algoName("RSA (Shor-breakable) — use ML-KEM"), "RSA");
  assert.equal(algoName("Weak cipher (DES (legacy) — x) — y"), "Weak cipher");
  assert.equal(algoName("TLS: kRSA in ssl_ciphers"), "kRSA (TLS setting)");
  assert.equal(algoName("X.509 certificate RSA-2048 — Shor-breakable"), "RSA-2048");
});

// The same table as python/tests/test_algo_name.py (SHARED and MORE): one rule in two languages.
test("algoName matches report._algo_name on every pair of the shared table", () => {
  const pairs = [
    ["Elliptic-curve crypto (ECDSA/ECDH/EC — Shor-breakable) — use ML-KEM / ML-DSA", "Elliptic-curve crypto"],
    ["RSA (Shor-breakable) — use ML-KEM", "RSA"],
    ["Weak cipher (DES (legacy) — x) — y", "Weak cipher"],
    ["TLS: kRSA in ssl_ciphers", "kRSA (TLS setting)"],
    ["X.509 certificate RSA-2048 — Shor-breakable", "RSA-2048"],
    ["JWT classical signing algorithm (RS/ES/PS/EdDSA — Shor-breakable)", "JWT classical signing algorithm"],
    ["JSON Web Key with classical key type (RSA/EC/OKP — Shor-breakable)", "JSON Web Key with classical key type"],
    ["private key EC-P256 — Shor-breakable", "EC-P256"],
    ["SSH: ssh-rsa in HostKeyAlgorithms", "ssh-rsa (SSH setting)"],
    ["RSA", "RSA"],
    ["", ""],
    ["A (b) c (d) — e", "A c"],
    ["Open bracket (never closed — x", "Open bracket"],
    ["Close only) — x", "Close only)"],
    ["MD5 (legacy hash)", "MD5"],
    ["private key (PEM block found, not parsed — x", "private key"],
  ];
  for (const [d, want] of pairs) assert.equal(algoName(d), want, d);
});

test("each output of the tool is recognised by its content", () => {
  assert.equal(kindOfFn({ type: "pq-readiness-attestation", subject: {} }), "attestation");
  assert.equal(kindOfFn({ findings: [], indicators_found: 0 }), "results");
  assert.equal(kindOfFn({ type: "pq-migration-plan", primitives: [] }), "migration");
  assert.equal(kindOfFn({ bomFormat: "CycloneDX", components: [] }), "cbom");
  assert.equal(kindOfFn({ hello: 1 }), null);
  assert.equal(kindOfFn("x"), null);
});

// ---- the word of an attestation, a policy, a file that is not a list ----
test("with an attestation, the word comes from the attestation, not from results.json", () => {
  const res = { findings: [f("quantum-vulnerable", RSA, "a.py:1")] };
  const att = { quantum_ready: false, summary: { quantum_vulnerable: 0 }, findings: [], coverage: cov({ unreadable_paths: 2 }) };
  const s = statusOf(normalize(res, att));
  assert.equal(s.word, "not-certified");
  assert.equal(s.blockers[0].key, "unreadable");
});

test("findings set aside by a policy ignore list block a clean word", () => {
  const s = statusOf(normalize({ findings: [], coverage: cov(), gating: { fail_on: "high", suppressed: 3 } }, null));
  assert.equal(s.word, "not-certified");
  assert.equal(s.blockers[0].key, "policy");
  assert.equal(s.blockers[0].count, 3);
});

test("a findings value that is not a list is no findings, not a crash", () => {
  assert.equal(normalize({ findings: { a: 1 } }, null).assets.length, 0);
  assert.equal(normalize({ findings: [null, 7, "x"] }, null).assets.length, 0);
});

test("a set-aside count that is not a whole number is no blocker", () => {
  for (const bad of ["3", 2.5, -3]) assert.equal(statusOf(normalize({ findings: [], coverage: cov(), gating: { suppressed: bad } }, null)).word, "no-finding", String(bad));
});


test("relevanceOf agrees with engine.finding_relevance on the shared table", async () => {
  const { readFile } = await import("node:fs/promises");
  const url = new URL("../fixtures/relevance-table.json", import.meta.url);
  const { rows } = JSON.parse(await readFile(url, "utf8"));
  for (const [location, detail, tier] of rows) {
    assert.equal(relevanceOf({ category: "quantum-vulnerable", detail, location }), tier, location);
  }
});
