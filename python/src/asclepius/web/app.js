/* asclepius — offline PQ-readiness dashboard (ES modules, no build, no network).
 *
 * Renders from asclepius's REAL output:
 *   results.json      = `asc pq-scan ./repo --format json`   (findings -> Exposure + Migration)
 *   attestation.json  = `asc attest ./repo ...`              (signed evidence -> Overview + Evidence)
 *
 * Data load order:
 *   1. files dropped or picked at runtime
 *   2. fetch('./results.json') + fetch('./attestation.json') (the files `asc dashboard` serves)
 *   3. ASC_SAMPLE (sample-data.js — a REAL captured scan; the default demo)
 *
 * This file is the only owner of state. The views render; model.js, route.js and integrity.js are
 * pure. The signature is never claimed "valid" here — ML-DSA-65 verification is `asc verify`.
 */
import { el } from "./dom.js";
import { normalize, reconstructResult } from "./model.js";
import { parse, format } from "./route.js";
import { sha256Hex, consistency, cbomCheck, crossCheck } from "./integrity.js";
import { readFiles, pickFiles as pick, fetchServed, mergeLoad, servedParts } from "./loader.js";
import { dotEl } from "./ui.js";
import { topbar, banner, mismatch, problemsBanner, footer } from "./shell.js";
import * as overview from "./view-overview.js";
import * as exposure from "./view-exposure.js";
import * as migration from "./view-migration.js";
import * as evidence from "./view-evidence.js";
import * as certificates from "./view-certificates.js";
import * as deadlines from "./view-deadlines.js";
import * as changes from "./view-changes.js";
import * as detail from "./panel-detail.js";
import * as integrityDialog from "./dialog-integrity.js";
import { ASC_SAMPLE } from "./sample-data.js";

// ---------- state ----------
// The address holds the view, the filters and the open item (route.js); `go` is the only way to change
// them, so Back, Forward and a shared link all work. S holds what the address does not.
const S = { verify: null, toast: null, banner: true, model: null, source: "sample", files: null, parts: null, opener: null, problems: [] };
let toastTimer = null;
function route() { return parse(location.hash); }
function go(patch) {
  const next = format({ ...route(), ...patch });
  if (location.hash !== next) location.hash = next;   // a history entry: Back and Forward work
  render();                                            // now, so focus can be set after it
}
let renderedHash = null;
function onHashChange() { if (location.hash !== renderedHash) render(); }   // Back, Forward, a typed address
function setState(patch) { Object.assign(S, patch); render(); }
function toast(msg) {
  if (toastTimer) clearTimeout(toastTimer);
  S.toast = msg; render();
  toastTimer = setTimeout(function () { S.toast = null; render(); }, 2800);
}

// ---------- data loading ----------
// parts: { results, attestation, attestationBytes, cbomBytes, migration }. `reconstructed` marks a
// result that the page rebuilt from the attestation: it is not a second file, so nothing is compared.
function ingest(parts, source, keepView) {
  try {
    S.model = normalize(parts.results || { findings: [] }, parts.attestation || null, parts.migration || null);
    S.model.cross = parts.reconstructed ? null : crossCheck(parts.results, parts.attestation);
    S.model.inventorySource = parts.reconstructed ? "attestation" : "results";   // the file the inventory really comes from
    S.files = { attestationBytes: parts.attestationBytes || null, cbomBytes: parts.cbomBytes || null };
    S.parts = parts;
    S.source = source;
    S.verify = null;
    // A load by the person opens the Overview of the new data; an automatic upgrade to the served
    // files keeps the address (so a shared link to a view stays on that view).
    if (source === "loaded" && !keepView) go({ view: "overview", risk: "all", module: "ALL", all: false, item: null });
    else render();
  } catch (e) { toast("Could not read the scan: " + e.message); }
}
function loadFiles(fileList) {
  readFiles(fileList, function (got) {
    const why = (got.problems || []).map(function (p) { return p.file + " could not be read: " + p.reason; }).join(". ");
    if (!(got.results || got.attestation || got.migration || got.cbomBytes)) { toast(why || "No output of asclepius in the dropped files"); return; }
    ingest(mergeLoad({ source: S.source, parts: S.parts }, got), "loaded");
    const names = [got.results && "the scan", got.attestation && "the attestation", got.cbomBytes && "the CBOM", got.migration && "the migration plan"].filter(Boolean);
    toast("Loaded " + names.join(", ") + (why ? ". " + why : ""));
  });
}
function pickFiles() { pick(loadFiles); }
function bootstrap() {
  const notice = document.getElementById("file-notice");
  if (notice) notice.remove();   // modules run: the page is served, so the notice for file:// goes
  const sample = function () {
    const x = ASC_SAMPLE || {};
    ingest({ results: x.result || { findings: [] }, attestation: x.attestation || null, migration: x.migration || null }, "sample");
  };
  if (location.protocol !== "http:" && location.protocol !== "https:") { sample(); return; }
  // Served: the sample is all or nothing. It shows only when the directory serves neither results.json
  // nor attestation.json. A served file that cannot be used is named, and the other files show.
  render();   // the frame, while the files load
  fetchServed().then(function (list) {
    const s = servedParts(list);
    S.problems = s.problems;
    if (s.useSample) sample();
    else if (s.parts) ingest(s.parts, "served", true);
    else { S.model = normalize({ findings: [] }, null); S.source = "served"; render(); }
  });
}

// ---------- integrity check: hashes and consistency only. The signature check is `asc verify`. ----------
function openIntegrity(e) {
  const m = S.model, a = m && m.attestation;
  if (!a) { toast("Load an attestation.json to check it"); return; }
  S.opener = e && e.currentTarget ? e.currentTarget.getAttribute("data-open") : null;
  S.verify = { done: false };
  render();
  runVerify(a).then(function (v) { if (S.verify) { S.verify = v; render(); } });
}
function closeVerify() { S.verify = null; render(); restoreFocus(S.opener); }
async function runVerify(a) {
  const subtle = globalThis.crypto && globalThis.crypto.subtle;
  const bytes = S.files && S.files.attestationBytes;
  const hash = bytes ? await sha256Hex(bytes, subtle) : null;
  return {
    done: true,
    file: bytes ? (hash === null ? "unavailable" : "hashed") : "no-file",
    hash: hash,
    cbom: await cbomCheck(S.files && S.files.cbomBytes, a, subtle),
    consistency: consistency(a),
    cross: S.model.cross,
  };
}

function exportPack() {
  const m = S.model;
  const blob = { result: m.attestation ? null : reconstructResult(m), attestation: m.attestation, exported_by: "asclepius-dashboard", note: "offline evidence bundle" };
  try {
    const data = new Blob([JSON.stringify(blob, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(data);
    const a = el("a", { href: url, download: "asclepius-evidence.json" });
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    toast("Evidence bundle exported");
  } catch (e) { toast("Export blocked: " + e.message); }
}

function closeItem(id) { go({ item: null }); restoreFocus(id); }
const act = { go, closeItem, openIntegrity, closeVerify, pickFiles, exportPack, dismissBanner: function () { setState({ banner: false }); } };

// ---------- focus: a panel or a dialog keeps it while open and gives it back on close ----------
// Each control that opens one carries data-open (the item id, or "integrity"). The page renders from
// scratch, so the control is found again by that attribute.
function restoreFocus(key) {
  if (!key) return;
  const all = document.querySelectorAll("[data-open]");
  for (const n of all) if (n.getAttribute("data-open") === key) { n.focus(); return; }
}
function focusables(root) {
  return Array.prototype.filter.call(root.querySelectorAll("button, a[href], input, [tabindex]"), function (n) { return n.getAttribute("tabindex") !== "-1"; });
}
function trap(e) {
  const box = document.querySelector(".modal") || document.querySelector(".drawer");
  if (!box || e.key !== "Tab") return;
  const f = focusables(box);
  if (!f.length) return;
  const first = f[0], last = f[f.length - 1];
  if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
  else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  else if (!box.contains(document.activeElement)) { e.preventDefault(); first.focus(); }
}

// ---------- top-level render ----------
// The key of the focused control: a control that a render rebuilds gets focus back by this key.
function focusKey() {
  const n = document.activeElement;
  return n && n.getAttribute ? n.getAttribute("data-focus") || n.getAttribute("data-open") : null;
}
function focusByKey(key) {
  if (!key) return false;
  for (const n of document.querySelectorAll("[data-focus], [data-open]")) {
    if (n.getAttribute("data-focus") === key || n.getAttribute("data-open") === key) { n.focus(); return true; }
  }
  return false;
}

function render() {
  const root = document.getElementById("app");
  if (!root) return;
  const key = focusKey();
  root.textContent = "";
  let r;
  try {
    r = route();
    renderInto(root, r);
  } catch (e) {
    // a loaded file that the page cannot show: say so, keep the page usable, keep no broken state
    S.model = null; S.verify = null; S.parts = null;
    root.textContent = "";
    root.appendChild(el("div", { class: "page" },
      el("h1", { class: "h-title", tabindex: "-1" }, "This file cannot be shown"),
      el("p", { class: "h-sub" }, "The page could not show the loaded file: " + (e && e.message ? e.message : String(e)) + ". Load the files that asclepius writes: results.json, attestation.json, attestation.cbom.json, migration.json."),
      el("button", { class: "btn btn-outline", onClick: pickFiles }, "Load scan")));
    return;
  }
  const box = document.querySelector(".modal") || document.querySelector(".drawer");
  if (box && !box.contains(document.activeElement)) { if (!focusByKey(key) || !box.contains(document.activeElement)) { const f = focusables(box); if (f.length) f[0].focus(); } }
  else if (!box && r.view !== lastView) { const h = document.querySelector("main h1"); if (h) h.focus(); }
  else if (!box) focusByKey(key);
  lastView = r.view;
}

function renderInto(root, r) {
  const m = S.model || normalize({ findings: [] }, null);
  renderedHash = location.hash;
  const views = { overview: overview, exposure: exposure, migration: migration, certificates: certificates,
    deadlines: deadlines, changes: changes, evidence: evidence };
  const main = el("main", { class: "main", id: "main" });
  main.appendChild(views[r.view].render(m, r, act));
  main.appendChild(footer(m));
  const app = el("div", { class: "app" }, topbar(m, r, act));
  const w = mismatch(m); if (w) app.appendChild(w);
  const pr = problemsBanner(S.problems); if (pr) app.appendChild(pr);
  const b = banner(S, act); if (b) app.appendChild(b);
  app.appendChild(main);
  const d = detail.render(m, r, act); if (d) app.appendChild(d);
  const vm = integrityDialog.render(S, act); if (vm) app.appendChild(vm);
  if (S.toast) app.appendChild(el("div", { class: "toast", role: "status" }, dotEl("accent"), el("div", { class: "toast-text" }, S.toast)));
  root.appendChild(app);
}
let lastView = null;

// ---------- global wiring ----------
document.addEventListener("keydown", function (e) {
  if (e.key === "Escape") {
    if (S.verify) closeVerify();
    else { const item = route().item; if (item) closeItem(item); }
  }
  trap(e);
});
window.addEventListener("hashchange", onHashChange);
["dragenter", "dragover"].forEach(function (ev) {
  window.addEventListener(ev, function (e) { e.preventDefault(); document.getElementById("dropzone").classList.add("show"); });
});
["dragleave", "drop"].forEach(function (ev) {
  window.addEventListener(ev, function (e) {
    e.preventDefault();
    if (ev === "dragleave" && e.relatedTarget) return;
    document.getElementById("dropzone").classList.remove("show");
    if (ev === "drop" && e.dataTransfer && e.dataTransfer.files.length) loadFiles(e.dataTransfer.files);
  });
});

bootstrap();
