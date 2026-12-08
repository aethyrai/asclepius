import { test } from "node:test";
import assert from "node:assert/strict";
import { makeEnv, textLines, walk, Element } from "./fake-dom.mjs";
import { webModule } from "./_paths.mjs";
globalThis.document = makeEnv("").document;
const { normalize } = await webModule("model.js");
const { DEFAULTS } = await webModule("route.js");
const overview = await webModule("view-overview.js");
const detail = await webModule("panel-detail.js");
const evidence = await webModule("view-evidence.js");
const await_evidence = (m) => textLines(evidence.render(m, { ...DEFAULTS, view: "evidence" }, spy())).join("\n");

const RSA = "RSA (Shor-breakable) — use ML-KEM for key exchange, ML-DSA for signatures";
const AES = "Weak/legacy symmetric ciphers (DES/3DES/RC4; AES-128 is Grover-weakened) — use AES-256";
const result = { findings: [
  { category: "quantum-vulnerable", detail: RSA, location: "tls/a.py:1", relevance: "source" },
  { category: "quantum-weakened", detail: AES, location: "vpn/b.c:2", relevance: "source" },
] };
function spy() { const calls = []; return { calls, go: (p) => calls.push(p), openIntegrity() {}, pickFiles() {}, exportPack() {}, closeVerify() {} }; }
function clickText(root, text) {
  let hit = null; walk(root, (n) => { if (!hit && n instanceof Element && (n.tagName === "BUTTON" || n.tagName === "A") && textLines(n).join(" ").includes(text)) hit = n; });
  assert.ok(hit, "no control with text: " + text); hit.click();
}

test("each overview count links to its filtered view", () => {
  const act = spy(), root = overview.render(normalize(result, null), { ...DEFAULTS }, act);
  clickText(root, "Shor-breakable"); clickText(root, "Grover-weakened");
  assert.deepEqual(act.calls.slice(0, 2), [{ view: "exposure", risk: "shor", item: null }, { view: "exposure", risk: "grover", item: null }]);
});

test("overview states the evidence status in words", () => {
  const att = { quantum_ready: false, summary: { quantum_vulnerable: 1 }, signer: { algorithm: "ML-DSA-65", key_id: "sha256:ab" }, subject: { path: "x", files_scanned: 2 } };
  const text = textLines(overview.render(normalize(result, att), { ...DEFAULTS }, spy())).join("\n");
  assert.match(text, /As stated by the loaded file\. This page does not check the signature\. Run/);
  assert.match(text, /^From the attestation$/m);
  assert.doesNotMatch(text, /\bclean\b/i);
});

test("no attestation: unsigned, the attest command, not signed source", () => {
  const text = textLines(overview.render(normalize(result, null), { ...DEFAULTS }, spy())).join("\n");
  assert.match(text, /Unsigned/);
  assert.match(text, /asc attest/);
  assert.match(text, /From results\.json, not signed/);
});

test("detail panel links: show in migration / show in exposure", () => {
  const m = normalize(result, null), a = m.assets.find((x) => x.category === "quantum-vulnerable");
  const act = spy(), root = detail.render(m, { ...DEFAULTS, view: "exposure", item: a.id }, act);
  clickText(root, "Show in Migration");
  assert.deepEqual(act.calls[0], { view: "migration", module: "tls", item: a.id });
  const act2 = spy(), root2 = detail.render(m, { ...DEFAULTS, view: "migration", item: a.id }, act2);
  clickText(root2, "Show in Exposure");
  assert.deepEqual(act2.calls[0], { view: "exposure", risk: "all", module: "ALL", item: a.id });
});

test("detail panel: unknown item renders nothing", () => {
  assert.equal(detail.render(normalize(result, null), { ...DEFAULTS, item: "nope" }, spy()), null);
});

test("a pq-allow line is not called NOT CERTIFIED by the text report", () => {
  const c = { suppressed_lines: { count: 1, sample: ["a.py:3"] }, settings: {}, excluded_classes: [] };
  const text = textLines(overview.render(normalize({ findings: [], clean: true, coverage: c }, null), { ...DEFAULTS }, spy())).join("\n");
  assert.match(text, /The daily scan honours the marker\. A signed statement does not\./);
  assert.doesNotMatch(text, /text report says NOT CERTIFIED/);
});

test("an empty inventory has no share", () => {
  const text = textLines(overview.render(normalize({ findings: [], coverage: { settings: {}, excluded_classes: [] } }, null), { ...DEFAULTS }, spy())).join("\n");
  assert.doesNotMatch(text, /0 of 0/);
  assert.match(text, /No primitive in the inventory/);
});

test("the attestation label does not say signed", () => {
  const att = { quantum_ready: true, summary: {}, subject: { path: "x" } };
  const text = textLines(overview.render(normalize({ findings: [] }, att), { ...DEFAULTS }, spy())).join("\n");
  assert.match(text, /^From the attestation$/m);
  assert.doesNotMatch(text, /From the signed attestation/);
});

// ---- the integrity dialog and the warning for two scans ----
const dialog = await webModule("dialog-integrity.js");
const shell = await webModule("shell.js");
const ATT = { quantum_ready: false, summary: {}, findings: [], signer: { algorithm: "ML-DSA-65", key_id: "sha256:ab" }, cbom: { sha256: "sha256:00" } };
const verifyText = (v) => textLines(dialog.render({ model: { attestation: ATT }, verify: v }, spy())).join("\n");
const ok = { ok: true, mismatches: [] };

test("no subtle crypto: the dialog says so and shows no pass for the hash", () => {
  const t = verifyText({ done: true, file: "unavailable", hash: null, cbom: { state: "unavailable", hash: null }, consistency: ok, cross: null });
  assert.match(t, /Hash not available in this context/);
  assert.doesNotMatch(t, /SHA-256 of attestation\.json, as read/);
  assert.match(t, /It does not check the ML-DSA signature\./);
});

test("the full hash of the file is shown for sha256sum", () => {
  const h = "a".repeat(64);
  assert.match(verifyText({ done: true, file: "hashed", hash: h, cbom: { state: "absent", hash: null }, consistency: ok, cross: null }), new RegExp(h));
});

test("a cbom and a scan that do not match are named", () => {
  const t = verifyText({ done: true, file: "hashed", hash: "b".repeat(64), cbom: { state: "mismatch", hash: "c".repeat(64) },
    consistency: { ok: false, mismatches: [{ field: "quantum_safe", stated: 2, found: 1 }] },
    cross: { ok: false, onlyInResults: ["x"], onlyInAttestation: [], pack: "not stated" } });
  assert.match(t, /CBOM: its SHA-256 differs/);
  assert.match(t, /quantum_safe states 2, findings 1/);
  assert.match(t, /The scan file and the attestation do not describe the same scan/);
});

test("the warning for two scans shows only on a mismatch", () => {
  assert.equal(shell.mismatch({ cross: null }), null);
  assert.equal(shell.mismatch({ cross: { ok: true } }), null);
  assert.match(textLines(shell.mismatch({ cross: { ok: false } })).join(" "), /do not describe the same scan/);
});

// ---- every field of a file, flattened ----
const { flatFields } = await webModule("ui.js");

test("flatFields lists each value with its path, and skips the named keys", () => {
  const rows = flatFields({ a: 1, b: { c: "x", d: [1, 2] }, skip: { z: 1 }, e: [{ f: "g" }], n: null }, ["skip"]);
  assert.deepEqual(rows, [["a", "1"], ["b.c", "x"], ["b.d", "1, 2"], ["e[1].f", "g"], ["n", "null"]]);
});

test("detail panel shows the plan entry and its code sample, marked review before use", () => {
  const m = normalize(result, null, { primitives: [{ family: "RSA", locations: ["tls/a.py:1"], languages: ["python"], target: [{ kind: "signature", classical: "RSA", pq_target: "ML-DSA-65", hybrid: "", strong_target: "ML-DSA-87" }], recommendation: { summary: "RSA is Shor-breakable." } }],
    samples: [{ language: "python", library: "oqs-python", install: "pip install oqs", manifest: "requirements.txt", file: "pq_hybrid_python.py", code: "# zz-code-marker" }] });
  const a = m.assets.find((x) => x.category === "quantum-vulnerable");
  const text = textLines(detail.render(m, { ...DEFAULTS, item: a.id }, spy())).join("\n");
  assert.match(text, /signature: RSA → ML-DSA-65/);
  assert.match(text, /Review before use/);
  assert.match(text, /zz-code-marker/);
});

test("the dialog says that the attestation records no CBOM", () => {
  const t = verifyText({ done: true, file: "hashed", hash: "d".repeat(64), cbom: { state: "not-stated", hash: "e".repeat(64) }, consistency: ok, cross: null });
  assert.match(t, /The attestation records no CBOM hash/);
  assert.doesNotMatch(t, /differs/);
});

test("an attestation with no signer and no file count: the page invents neither", () => {
  const att = { quantum_ready: false, summary: { quantum_vulnerable: 0 }, findings: [], subject: { path: "x" } };
  const text = textLines(overview.render(normalize({ findings: [] }, att), { ...DEFAULTS }, spy())).join("\n");
  assert.doesNotMatch(text, /ML-DSA-65/);
  assert.doesNotMatch(text, /0 files scanned/);
  assert.match(text, /states no signer/);
  const ev = await_evidence(normalize({ findings: [] }, att));
  assert.doesNotMatch(ev, /ML-DSA-65/);
  const dlg = textLines(dialog.render({ model: { attestation: att }, verify: { done: true, file: "no-file", cbom: { state: "absent" }, consistency: ok, cross: null } }, spy())).join("\n");
  assert.match(dlg, /Signer field: not stated\./);   // the tool's own algorithm may be named; the file's signer is not invented
});

test("an inventory built from the attestation says so", () => {
  const att = { quantum_ready: true, summary: {}, findings: [{ category: "quantum-safe", detail: "ML-KEM — x", location: "a.py:1" }], subject: { path: "t" } };
  const m = normalize({ findings: att.findings }, att);
  m.inventorySource = "attestation";
  const text = textLines(overview.render(m, { ...DEFAULTS }, spy())).join("\n");
  assert.doesNotMatch(text, /From results\.json/);
});

test("the dialog says why a syntax-tree scan has other findings", () => {
  const t = verifyText({ done: true, file: "hashed", hash: "a".repeat(64), cbom: { state: "absent" }, consistency: ok,
    cross: { ok: true, astScan: true, astInfo: 1, onlyInResults: ["x"], onlyInAttestation: [], pack: "same", setAside: 0 } });
  assert.match(t, /from a syntax-tree scan \(pq-scan --ast\)/);
  assert.doesNotMatch(t, /do not describe the same scan/);
});

test("the warning for two scans names a syntax-tree scan when results.json is one", () => {
  const t = textLines(shell.mismatch({ cross: { ok: false, astScan: true, astInfo: null, onlyInResults: ["a"], onlyInAttestation: ["b", "c"] } })).join(" ");
  assert.match(t, /do not describe the same scan/);
  assert.match(t, /syntax-tree scan/);
});

test("a syntax-tree scan of the same tree shows information with the number, not a warning", () => {
  const t = textLines(shell.mismatch({ cross: { ok: true, astScan: true, astInfo: 1, onlyInResults: [], onlyInAttestation: ["x"] } })).join(" ");
  assert.match(t, /results\.json is from a syntax-tree scan \(pq-scan --ast\)\. It differs from the attestation in 1 finding, all in \.py files of the same tree\./);
  assert.doesNotMatch(t, /do not describe the same scan/);
});

test("a set-aside count shows as information with both numbers, never silence", () => {
  const t = textLines(shell.mismatch({ cross: { ok: true, policyInfo: 2, astInfo: null, onlyInResults: [], onlyInAttestation: ["a", "b"] } })).join(" ");
  assert.match(t, /results\.json states that a policy file set aside 2 findings\. 2 findings are only in the attestation\./);
});

test("an inventory from results.json shows the set-aside count beside its findings", () => {
  const m = normalize({ findings: [], coverage: { settings: {}, excluded_classes: [] }, gating: { fail_on: "high", suppressed: 2 } }, { quantum_ready: false, summary: { quantum_vulnerable: 2 }, findings: [], subject: { path: "t" } });
  const text = textLines(overview.render(m, { ...DEFAULTS }, spy())).join("\n");
  assert.match(text, /0 findings in 0 primitives\. 2 more findings were set aside by a policy file/);
});

// ---- the signing module on the Evidence view, the overview and the dialog ----
const MODULE = { name: "Go Cryptographic Module", version: "v1.26.0", build: "v1.26.0-cd900eea", certificate: "CMVP #5581",
  fips140_enabled: true, release: true, program: "asclepius-signer 0.2.0", platform: "darwin/arm64" };
const withModule = (module) => ({ schema_version: "3", quantum_ready: false, summary: {}, findings: [], subject: { path: "x" },
  signer: module === undefined ? { algorithm: "ML-DSA-65" } : { algorithm: "ML-DSA-65", key_id: "sha256:ab", module } });

test("the Evidence view shows each field of the module, as stated by the file", () => {
  const text = await_evidence(normalize(result, withModule(MODULE)));
  assert.match(text, /Signing module, as stated by the file/);
  for (const v of ["Go Cryptographic Module", "v1.26.0-cd900eea", "CMVP #5581", "asclepius-signer 0.2.0", "darwin/arm64"]) assert.ok(text.includes(v), v);
  assert.match(text, /the signer's own statement/);
});

test("the Evidence view: a development statement, an unknown build, and a statement with no module", () => {
  const dev = await_evidence(normalize(result, withModule({ ...MODULE, release: false, certificate: null })));
  assert.match(dev, /development build of the signer/);
  assert.doesNotMatch(dev, /CMVP/);
  assert.match(await_evidence(normalize(result, withModule({ ...MODULE, build: "v9" }))), /unknown/);
  assert.match(await_evidence(normalize(result, withModule(undefined))), /this statement names no signing module/);
});

test("the overview names the module in its sentence on the signer", () => {
  const text = textLines(overview.render(normalize(result, withModule(MODULE)), { ...DEFAULTS }, spy())).join("\n");
  assert.match(text, /Go Cryptographic Module v1\.26\.0, build v1\.26\.0-cd900eea, certificate CMVP #5581/);
  assert.match(text, /This page does not check the signature/);
});

test("the dialog names the module as stated and still does not check the signature", () => {
  const v = { done: true, file: "hashed", hash: "a".repeat(64), cbom: { state: "absent", hash: null }, consistency: ok, cross: null };
  const t = textLines(dialog.render({ model: { attestation: withModule(MODULE) }, verify: v }, spy())).join("\n");
  assert.match(t, /Signing module, as stated by the file: Go Cryptographic Module v1\.26\.0, build v1\.26\.0-cd900eea, certificate CMVP #5581/);
  assert.match(t, /It does not check the ML-DSA signature\./);
  const none = textLines(dialog.render({ model: { attestation: withModule(undefined) }, verify: v }, spy())).join("\n");
  assert.match(none, /this statement names no signing module/);
});
