// Where the data comes from: dropped or picked files, and the files that `asc dashboard` serves.
// It reads and parses; it renders nothing. It keeps the bytes of the attestation and of the CBOM as
// read, so the integrity check hashes the file, not a copy made by the page. Parsed files are
// untrusted input to the page.
import { el } from "./dom.js";
import { kindOf } from "./model.js";

function parse(bytes) {
  try { return JSON.parse(new TextDecoder("utf-8").decode(bytes)); } catch (e) { return null; }
}

// The parts of a set of files: { results, attestation, attestationBytes, cbomBytes, migration }.
export function classify(files) {
  const got = { results: null, attestation: null, attestationBytes: null, cbomBytes: null, migration: null, problems: [] };
  for (const bytes of files) {
    const obj = parse(bytes), k = kindOf(obj);
    const why = k === "results" || k === "attestation" ? problemOf(k, obj) : null;
    if (why) { got.problems.push({ file: k + ".json", reason: why }); continue; }   // never shown in part
    if (k === "results") got.results = obj;
    else if (k === "attestation") { got.attestation = obj; got.attestationBytes = bytes; }
    else if (k === "cbom") got.cbomBytes = bytes;
    else if (k === "migration") got.migration = obj;
  }
  return got;
}

// Read dropped or picked files. Calls done(parts) once, when each file is read.
export function readFiles(fileList, done) {
  const list = Array.prototype.slice.call(fileList);
  if (!list.length) return;
  Promise.all(list.map(function (file) {
    return new Promise(function (resolve) {
      const r = new FileReader();
      r.onload = function () { resolve(new Uint8Array(r.result)); };
      r.onerror = function () { resolve(new Uint8Array(0)); };
      r.readAsArrayBuffer(file);
    });
  })).then(function (all) { done(classify(all)); });
}

export function pickFiles(onFiles) {
  const inp = el("input", { type: "file", accept: ".json,application/json", multiple: "true" });
  inp.addEventListener("change", function () { onFiles(inp.files); });
  inp.click();
}

// The files in the served directory, when the page is served over http(s): [{ name, status, bytes }].
export function fetchServed() {
  const get = (name) => fetch("./" + name)
    .then((r) => (r.ok ? r.arrayBuffer().then((b) => ({ name, status: r.status, bytes: new Uint8Array(b) })) : { name, status: r.status, bytes: null }))
    .catch(() => ({ name, status: 0, bytes: null }));
  return Promise.all(Object.keys(SERVED_KIND).map(get));
}

// What the page holds after a drop: the dropped files, plus the loaded files of the other kinds.
// prev = { source, parts }. Nothing of the bundled sample is kept: a drop onto the sample shows
// only the person's own files. An attestation alone gives its own findings as the scan result (marked
// `reconstructed`: not a second file, so nothing is compared). A new attestation drops the CBOM of
// the one before.
export function mergeLoad(prev, got) {
  const held = prev && prev.source !== "sample" && prev.parts ? prev.parts : {};
  const newAttestation = !!got.attestation;
  const parts = {
    results: got.results || null,
    attestation: got.attestation || held.attestation || null,
    attestationBytes: newAttestation ? got.attestationBytes : held.attestationBytes || null,
    cbomBytes: got.cbomBytes || (newAttestation ? null : held.cbomBytes || null),
    migration: got.migration || held.migration || null,
    reconstructed: false,
  };
  if (!parts.results && !newAttestation && held.results) {
    parts.results = held.results;
    parts.reconstructed = !!held.reconstructed;
  }
  if (!parts.results && parts.attestation) {
    parts.results = { findings: Array.isArray(parts.attestation.findings) ? parts.attestation.findings : [] };
    parts.reconstructed = true;
  }
  return parts;
}

// Why a parsed output cannot be shown, or null. The page shows a file whole or names why it does not:
// a damaged file is never shown in part under a label that it does not deserve.
export function problemOf(kind, obj) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return "the file is not a JSON object";
  const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
  if ("findings" in obj || kind === "results") {
    if (!Array.isArray(obj.findings)) return "findings is not a list";
    for (let i = 0; i < obj.findings.length; i++) {
      const f = obj.findings[i];
      if (!isObj(f)) return "finding " + (i + 1) + " is not an object";
      for (const k of ["category", "detail", "location"]) if (typeof f[k] !== "string") return "finding " + (i + 1) + ": " + k + " is not text";
    }
  }
  if ("coverage" in obj) {
    if (!isObj(obj.coverage)) return "coverage is not an object";
    for (const k of ["suppressed_lines", "templated_settings", "unclassified_config_algorithms", "settings"]) {
      if (k in obj.coverage && !isObj(obj.coverage[k])) return "coverage." + k + " is not an object";
    }
  }
  if ("targets_scanned" in obj && !Array.isArray(obj.targets_scanned)) return "targets_scanned is not a list";
  if (kind === "attestation") {
    if ("subject" in obj && !isObj(obj.subject)) return "subject is not an object";
    if ("signer" in obj && !isObj(obj.signer)) return "signer is not an object";
    if ("summary" in obj && !isObj(obj.summary)) return "summary is not an object";
  }
  return null;
}

const SERVED_KIND = { "results.json": "results", "attestation.json": "attestation", "attestation.cbom.json": "cbom", "migration.json": "migration" };

// What the page shows from the files of the served directory: [{ name, status, bytes }].
// The sample is all or nothing: it shows only when neither results.json nor attestation.json is
// served. A served file that cannot be used is named with the reason, and the other files show.
export function servedParts(list) {
  const got = { results: null, attestation: null, attestationBytes: null, cbomBytes: null, migration: null };
  const problems = [];
  let present = false;
  for (const f of list) {
    const kind = SERVED_KIND[f.name];
    if (!kind || f.status !== 200 || !f.bytes) continue;
    if (kind === "results" || kind === "attestation") present = true;
    let obj = null;
    try { obj = JSON.parse(new TextDecoder("utf-8").decode(f.bytes)); } catch (e) { problems.push({ file: f.name, reason: "the file is not JSON" }); continue; }
    if (kindOf(obj) !== kind) { problems.push({ file: f.name, reason: "the file is not an asclepius " + kind + " file" }); continue; }
    const why = kind === "results" || kind === "attestation" ? problemOf(kind, obj) : null;
    if (why) { problems.push({ file: f.name, reason: why }); continue; }
    if (kind === "results") got.results = obj;
    else if (kind === "attestation") { got.attestation = obj; got.attestationBytes = f.bytes; }
    else if (kind === "cbom") got.cbomBytes = f.bytes;
    else got.migration = obj;
  }
  const parts = got.results || got.attestation ? mergeLoad({ source: "loaded", parts: {} }, got) : null;
  return { parts, problems, useSample: !present };
}
