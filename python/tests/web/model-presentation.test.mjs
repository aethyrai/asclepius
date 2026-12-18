// Presentation fixes from the migration-engineer audit of 2026-12-17: the target of a card follows
// the role that the scan reported, a path is shown relative to the scanned folder, and the verdict
// "not quantum-ready" lists its reasons.
import { test } from "node:test";
import assert from "node:assert/strict";
import { webModule } from "./_paths.mjs";
const { normalize, statusOf, relLocation, scanRoots } = await webModule("model.js");

const f = (category, detail, location, role) =>
  ({ category, detail, location, exposure: role ? { role, exposure_years: role === "signature" ? 10 : 11 } : undefined });
const SIG = "RSA signatures (Shor-breakable) — use ML-DSA (FIPS 204)";
const RSA = "RSA (Shor-breakable) — use ML-KEM for key exchange, ML-DSA for signatures";
const X = "X25519 / X448 key agreement (Curve25519, Shor-breakable) — x";

test("the target of an asset follows the role of its findings", () => {
  const m = normalize({ findings: [
    f("quantum-vulnerable", SIG, "a/s.java:1", "signature"),
    f("quantum-vulnerable", X, "a/k.java:1", "key-establishment"),
    f("quantum-vulnerable", RSA, "a/r.py:1", "key-establishment"),
    f("quantum-vulnerable", RSA, "a/r.py:9", "signature"),
  ] }, null);
  const by = Object.fromEntries(m.assets.map((a) => [a.name, a.target]));
  assert.equal(by["RSA signatures"], "ML-DSA (FIPS 204)");
  assert.equal(by["X25519 / X448 key agreement"], "ML-KEM (FIPS 203)");
  assert.equal(by["RSA"], "ML-KEM (FIPS 203) for key exchange, ML-DSA (FIPS 204) for signatures");
});

test("no target names a CNSA parameter set", () => {
  const m = normalize({ findings: [f("quantum-vulnerable", RSA, "a/r.py:1", "key-establishment")] }, null);
  assert.ok(!/1024|-87/.test(m.assets[0].target));
});

test("a weakened asset keeps its family target", () => {
  const m = normalize({ findings: [f("quantum-weakened", "Legacy hash MD5/SHA-1 (broken classically) — x", "a/h.py:1")] }, null);
  assert.equal(m.assets[0].target, "SHA-384");
});

test("a path is shown relative to the scanned folder", () => {
  assert.equal(relLocation("/tmp/scan/estate/java/Sign.java:1", ["/tmp/scan/estate"]), "java/Sign.java:1");
  assert.equal(relLocation("/tmp/scan/estate/java/Sign.java:1", ["/tmp/scan/estate/"]), "java/Sign.java:1");
  assert.equal(relLocation("/other/x.py:3", ["/tmp/scan/estate"]), "/other/x.py:3");
  assert.equal(relLocation("rel/x.py:3", []), "rel/x.py:3");
  assert.equal(relLocation("/tmp/scan/estateX/y.py:1", ["/tmp/scan/estate"]), "/tmp/scan/estateX/y.py:1");
  const att = { quantum_ready: false, subject: { path: "/r" } };
  const m = normalize({ findings: [f("quantum-vulnerable", RSA, "/r/svc/a.py:4")] }, att);
  assert.equal(m.assets[0].occurrences[0].display, "svc/a.py:4");
  assert.equal(m.assets[0].occurrences[0].location, "/r/svc/a.py:4");
});

test("without an attestation the root is the folder that holds every finding", () => {
  const fs = [{ location: "/s/e/java/A.java:1" }, { location: "/s/e/go/t.go:6" }, { location: "/s/e/k1024.crt" }];
  assert.deepEqual(scanRoots(fs, null), ["/s/e"]);
  assert.deepEqual(scanRoots([{ location: "rel/a.py:1" }], null), []);
  assert.deepEqual(scanRoots([], null), []);
  assert.deepEqual(scanRoots([{ location: "/a.py:1" }, { location: "/b/c.py:2" }], null), []);
  assert.deepEqual(scanRoots(fs, { subject: { path: "/s" } }), ["/s"]);
});

test("not quantum-ready lists its reasons", () => {
  const m = normalize({ findings: [f("quantum-vulnerable", RSA, "a/r.py:1"), f("quantum-vulnerable", RSA, "a/r.py:2"),
                                   f("quantum-vulnerable", SIG, "a/s.java:1")] }, null);
  m.scopeStated = true;
  const st = statusOf(m);
  assert.equal(st.word, "not-ready");
  assert.deepEqual(st.reasons, [{ key: "shor", label: "Shor-breakable primitives", count: 2, findings: 3 }]);
  const att = statusOf({ ...m, attestation: { quantum_ready: false, summary: { quantum_vulnerable: 3 } } });
  assert.deepEqual(att.reasons, [{ key: "shor", label: "Shor-breakable findings, as the attestation states", count: 3, findings: 3 }]);
  const ready = statusOf({ ...m, attestation: { quantum_ready: true } });
  assert.deepEqual(ready.reasons, []);
});

test("a weakened protocol or other weakened asset has its own target", () => {
  const m = normalize({ findings: [
    f("quantum-weakened", "Old minimum TLS version in infrastructure settings — x", "a/m.tf:1"),
    f("quantum-weakened", "TLS: TLSv1 in ssl_protocols", "a/nginx.conf:1"),
    f("quantum-weakened", "SSH: hmac-sha1 in MACs", "a/sshd_config:1"),
    f("quantum-weakened", "SSH: blowfish-cbc in Ciphers", "a/sshd_config:2"),
    f("quantum-weakened", "TLS: EXPORT in ssl_ciphers", "a/nginx.conf:2"),
  ] }, null);
  const by = Object.fromEntries(m.assets.map((a) => [a.name, a.target]));
  assert.equal(by["Old minimum TLS version in infrastructure settings"], "TLS 1.3 (TLS 1.2 at the least)");
  assert.equal(by["TLSv1 (TLS setting)"], "TLS 1.3 (TLS 1.2 at the least)");
  assert.equal(by["hmac-sha1 (SSH setting)"], "HMAC-SHA-256 or stronger");
  assert.equal(by["blowfish-cbc (SSH setting)"], "AES-256-GCM");
  assert.equal(by["EXPORT (TLS setting)"], "see the recommendation");
});
