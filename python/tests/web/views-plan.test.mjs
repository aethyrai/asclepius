// The three planning views: Certificates (one row for each certificate), Deadlines (the migration
// deadlines and the certificate expiries by year) and Changes (new, unchanged and fixed against a
// baseline). Every value comes from a field of a loaded file.
import { test } from "node:test";
import assert from "node:assert/strict";
import { makeEnv, textLines, walk, Element } from "./fake-dom.mjs";
import { webModule } from "./_paths.mjs";
globalThis.document = makeEnv("").document;
const { normalize, certInventory, deadlineTimeline, baselineChanges } = await webModule("model.js");
const { DEFAULTS, VIEWS, parse } = await webModule("route.js");
const certificates = await webModule("view-certificates.js");
const deadlines = await webModule("view-deadlines.js");
const changes = await webModule("view-changes.js");

const RSA = "RSA (Shor-breakable) — use ML-KEM for key exchange, ML-DSA for signatures";
const SIG = "RSA signatures (Shor-breakable) — use ML-DSA (FIPS 204)";
const rec = (cn, notAfter, extra) => ({
  subject: "CN=" + cn, issuer: "CN=" + cn, serial: "1", not_before: "2025-01-01T00:00:00Z", not_after: notAfter,
  key: "RSA-2048", signature_algorithm: "sha256WithRSAEncryption", self_signed: true,
  sha256: "sha256:" + cn.padEnd(64, "0").slice(0, 64), ...extra,
});
const certFinding = (cn, notAfter, location, category, extra) => ({
  category: category || "quantum-vulnerable", target: "certs", location, relevance: "cert",
  detail: (category === "quantum-safe" ? "X.509 certificate ML-DSA-65 — post-quantum (FIPS 204); migration-ready"
    : "X.509 certificate RSA-2048 — Shor-breakable; migrate to ML-DSA / ML-KEM"),
  certificate: rec(cn, notAfter, extra),
  exposure: { role: "signature", exposure_years: 1 },
});
const RISK = { scan_year: 2026, horizon: { key_establishment: 2030, signature: 2031 },
  horizon_source: "OMB M-26-15; NIST IR 8547" };
function spy() { const calls = []; return { calls, go: (p) => calls.push(p) }; }
function text(node) { return textLines(node).join("\n"); }
function clickText(root, t) {
  let hit = null; walk(root, (n) => { if (!hit && n instanceof Element && n.tagName === "BUTTON" && textLines(n).join(" ").includes(t)) hit = n; });
  assert.ok(hit, "no button with text: " + t); hit.click();
}

test("the address knows the three views", () => {
  for (const v of ["certificates", "deadlines", "changes"]) {
    assert.ok(VIEWS.includes(v));
    assert.equal(parse("#" + v).view, v);
  }
});

test("one row for each certificate, classical first, the longest-lived first", () => {
  const m = normalize({ risk_inputs: RISK, findings: [
    certFinding("short", "2027-01-01T00:00:00Z", "/s/tls/a.crt"),
    certFinding("long", "2034-05-01T00:00:00Z", "/s/tls/b.crt"),
    certFinding("long", "2034-05-01T00:00:00Z", "/s/backup/b.crt"),
    certFinding("pq", "2040-01-01T00:00:00Z", "/s/tls/pq.crt", "quantum-safe"),
  ] }, null);
  const rows = certInventory(m);
  assert.deepEqual(rows.map((r) => r.subject), ["CN=long", "CN=short", "CN=pq"]);
  assert.equal(rows[0].locations.length, 2);
  assert.equal(rows[0].pastDeadline, true);
  assert.equal(rows[1].pastDeadline, false);
  assert.equal(rows[2].classical, false);
});

test("the certificates view lists each record and opens its inventory entry", () => {
  const m = normalize({ risk_inputs: RISK, findings: [certFinding("svc.example", "2033-02-03T00:00:00Z", "/s/tls/a.crt",
    undefined, { self_signed: false, issuer: "CN=Example CA" })] }, null);
  const act = spy();
  const root = certificates.render(m, { ...DEFAULTS, view: "certificates" }, act);
  const t = text(root);
  for (const want of ["CN=svc.example", "CN=Example CA", "RSA-2048", "sha256WithRSAEncryption", "2033-02-03",
    "valid after the signature deadline (2031)", "1 certificate"]) assert.ok(t.includes(want), want);
  clickText(root, "CN=svc.example");
  assert.equal(act.calls[0].item, m.assets[0].id);
});

test("no certificate: the view says what the scan reads", () => {
  const t = text(certificates.render(normalize({ findings: [] }, null), { ...DEFAULTS }, spy()));
  assert.match(t, /No certificate in the loaded scan/);
});

test("the deadlines: scan year, both deadlines with their findings, certificate expiries by year", () => {
  const f = (detail, loc, role) => ({ category: "quantum-vulnerable", detail, location: loc, relevance: "source",
    exposure: { role, exposure_years: 1 } });
  const m = normalize({ risk_inputs: RISK, findings: [
    f(RSA, "/s/a.py:1", "key-establishment"), f(RSA, "/s/a.py:2", "unknown"), f(SIG, "/s/b.py:1", "signature"),
    certFinding("c1", "2032-01-01T00:00:00Z", "/s/c1.crt"), certFinding("c2", "2032-06-01T00:00:00Z", "/s/c2.crt"),
  ] }, null);
  const tl = deadlineTimeline(m);
  assert.equal(tl.stated, true);
  assert.deepEqual(tl.events.map((e) => [e.year, e.kind]),
    [[2026, "now"], [2030, "deadline"], [2031, "deadline"], [2032, "expiry"]]);
  const kex = tl.events[1];
  assert.equal(kex.role, "key-establishment");
  assert.equal(kex.findings, 2);
  assert.equal(kex.unknown, 1);
  assert.equal(tl.events[2].findings, 3);
  assert.equal(tl.events[3].certs.length, 2);
  assert.equal(tl.events[3].afterSignatureDeadline, true);
  const t = text(deadlines.render(m, { ...DEFAULTS, view: "deadlines" }, spy()));
  for (const want of ["2026", "Scan year", "Key establishment deadline", "2 findings", "1 of them has no stated role",
    "Signature deadline", "2 certificates expire", "after the signature deadline", "OMB M-26-15; NIST IR 8547"]) {
    assert.ok(t.includes(want), want);
  }
});

test("no risk inputs: the deadlines view says so and invents no year", () => {
  const t = text(deadlines.render(normalize({ findings: [] }, null), { ...DEFAULTS }, spy()));
  assert.match(t, /states no risk inputs/);
  assert.doesNotMatch(t, /20[0-9][0-9]/);
});

test("changes since a baseline: the counts, and each new finding", () => {
  const m = normalize({ gating: { fail_on: "never", suppressed: 0, baseline: { path: "base.json", new: 1, unchanged: 1, fixed: 3 } },
    findings: [
      { category: "quantum-vulnerable", detail: RSA, location: "/s/new.py:4", relevance: "source", baseline_status: "new" },
      { category: "quantum-vulnerable", detail: RSA, location: "/s/old.py:1", relevance: "source", baseline_status: "unchanged" },
    ] }, null);
  const ch = baselineChanges(m);
  assert.equal(ch.stated, true);
  assert.deepEqual(ch.counts, { new: 1, unchanged: 1, fixed: 3 });
  assert.deepEqual(ch.items.map((i) => i.location), ["/s/new.py:4"]);
  const act = spy();
  const root = changes.render(m, { ...DEFAULTS, view: "changes" }, act);
  const t = text(root);
  for (const want of ["base.json", "1 new", "1 unchanged", "3 fixed", "new.py:4"]) assert.ok(t.includes(want), want);
  assert.ok(!t.includes("old.py:1"));
  clickText(root, "RSA");
  assert.equal(act.calls[0].item, m.assets[0].id);
});

test("no baseline: the changes view gives the command", () => {
  const t = text(changes.render(normalize({ findings: [] }, null), { ...DEFAULTS }, spy()));
  assert.match(t, /asc dashboard \. --baseline asclepius-baseline\.json/);
  assert.match(t, /--write-baseline/);
});

test("a hostile record is text: a non-string field shows as not stated", () => {
  const bad = certFinding("x", "2030-01-01T00:00:00Z", "/s/x.crt");
  bad.certificate.subject = { toString: null };
  bad.certificate.not_after = 42;
  const rows = certInventory(normalize({ findings: [bad] }, null));
  assert.equal(rows[0].subject, "not stated");
  assert.equal(rows[0].notAfter, "not stated");
  assert.equal(rows[0].pastDeadline, false);
});

// ---- the report-only profile: the page names it only when a loaded file has a profile block ----
const migrationView = await webModule("view-migration.js");
const detailPanel = await webModule("panel-detail.js");
const PROFILE = { name: "cnsa-2.0", approved: 1, limited: 0, not_approved: 2, unknown: 1,
  source: "NSA, CNSA 2.0 FAQ Ver. 2.2", note: "Report only." };

test("no profile block: no CNSA word on the migration view or the detail panel", () => {
  const m = normalize({ findings: [{ category: "quantum-vulnerable", detail: RSA, location: "/s/a.py:1", relevance: "source" }] }, null);
  const t = text(migrationView.render(m, { ...DEFAULTS, view: "migration" }, spy())) +
    text(detailPanel.render(m, { ...DEFAULTS, item: m.assets[0].id }, { closeItem() {}, go() {} }));
  assert.doesNotMatch(t, /CNSA/);
});

test("a profile block: the card, each status tag and the plan targets", () => {
  const m = normalize({ profile: PROFILE, findings: [
    { category: "quantum-vulnerable", detail: RSA, location: "/s/a.py:1", relevance: "source", cnsa: "not-approved" }] },
  null, { profile: { name: "cnsa-2.0", note: "Report only.", source: "FAQ", targets: [{ use: "Key establishment", target: "ML-KEM-1024 (FIPS 203)" }] } });
  const t = text(migrationView.render(m, { ...DEFAULTS, view: "migration" }, spy()));
  assert.match(t, /CNSA 2\.0 profile \(report only\)/);
  assert.match(t, /1 of 4 uses approved by its table/);
  assert.match(t, /ML-KEM-1024 \(FIPS 203\)/);
  const d = text(detailPanel.render(m, { ...DEFAULTS, item: m.assets[0].id }, { closeItem() {}, go() {} }));
  assert.match(d, /CNSA 2\.0: not approved/);
});

test("the signed block of the attestation wins over the block of the scan result", () => {
  const m = normalize({ profile: { ...PROFILE, approved: 9 }, findings: [] }, { profile: PROFILE });
  assert.equal(m.profile.approved, 1);
});

test("an unknown profile name shows nothing", async () => {
  const { profileCard, planProfile, statusTag } = await webModule("profile.js");
  assert.equal(profileCard({ name: "other" }), null);
  assert.equal(planProfile(null), null);
  assert.equal(statusTag("made-up"), null);
});

// ---- the status file: the state of each finding, and the counts on the Changes view ----
test("the changes view shows the status file, and the command when there is none", () => {
  const tracking = { path: "status.yml", sha256: "sha256:ab", entries: 3, open: 1, accepted: 1, in_progress: 0, done_but_found: 1, not_found: 1 };
  const t = text(changes.render(normalize({ tracking, findings: [] }, null), { ...DEFAULTS }, spy()));
  for (const want of ["status.yml", "3 entries", "1 finding is marked done and still found", "1 entry names a finding that the scan did not find"]) {
    assert.ok(t.includes(want), want);
  }
  assert.match(text(changes.render(normalize({ findings: [] }, null), { ...DEFAULTS }, spy())), /--write-status/);
});

test("the detail panel shows the state, owner, note and id of a location", () => {
  const m = normalize({ findings: [{ category: "quantum-vulnerable", detail: RSA, location: "/s/a.py:1", relevance: "source",
    fingerprint: "fp:0123456789abcdef", status: { state: "accepted", owner: "pki-team", note: "PKI-12" } }] }, null);
  const d = text(detailPanel.render(m, { ...DEFAULTS, item: m.assets[0].id }, { closeItem() {}, go() {} }));
  for (const want of ["accepted, pki-team", "PKI-12", "id fp:0123456789abcdef"]) assert.ok(d.includes(want), want);
});

test("a state that the page does not know is not shown", () => {
  const m = normalize({ findings: [{ category: "quantum-vulnerable", detail: RSA, location: "/s/a.py:1", status: { state: "wontfix" } }] }, null);
  assert.equal(m.assets[0].occurrences[0].status, null);
});

test("a transitive library is tagged in the detail panel", () => {
  const m = normalize({ findings: [{ category: "quantum-dependency", detail: "paramiko (pypi) provides RSA, ECDSA — transitive: in poetry.lock, not declared in a manifest of this folder",
    location: "/s/poetry.lock", ecosystem: "pypi", transitive: true }] }, null);
  const d = text(detailPanel.render(m, { ...DEFAULTS, item: m.assets[0].id }, { closeItem() {}, go() {} }));
  assert.match(d, /transitive \(lock file\)/);
});

test("with a profile block, the deadlines view adds its dates", () => {
  const dates = [{ date: "2027-01-01", text: "required in new acquisitions" }, { date: "2035", text: "goal" }];
  const m = normalize({ risk_inputs: RISK, profile: { ...PROFILE, dates }, findings: [] }, null);
  const tl = deadlineTimeline(m);
  assert.deepEqual(tl.events.filter((e) => e.kind === "profile").map((e) => e.year), [2027, 2035]);
  const t = text(deadlines.render(m, { ...DEFAULTS, view: "deadlines" }, spy()));
  assert.match(t, /CNSA 2\.0, 2027-01-01: required in new acquisitions/);
  const plain = text(deadlines.render(normalize({ risk_inputs: RISK, findings: [] }, null), { ...DEFAULTS }, spy()));
  assert.doesNotMatch(plain, /CNSA/);
});
