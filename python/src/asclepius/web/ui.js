// Helpers that every view shares. Colours are tone names; the values are in tokens.css only.
import { el } from "./dom.js";

// A tone is a class suffix: t-<tone> colours text, dot-<tone> fills a dot, edge-<tone> a border.
const RISK_TONE = { shor: "shor", grover: "grover", safe: "safe", dep: "dep" };
export function riskTone(risk) { return RISK_TONE[risk.key] || "dep"; }

export function lbl(text, cls) { return el("div", { class: "lbl" + (cls ? " " + cls : "") }, text); }
export function dotEl(tone) { return el("span", { class: "dot" + (tone ? " dot-" + tone : "") }); }
export function statCard(label, n, tone, unit) {
  return el("div", { class: "stat" }, lbl(label),
    el("div", { class: "stat-row" },
      el("div", { class: "n t-" + tone }, String(n)),
      el("div", { class: "u" }, unit)));
}
export function kvRow(k, v) {
  return el("div", { class: "kv" }, el("span", { class: "k" }, k), el("span", { class: "v" }, v));
}
export function pct(n, total) { return (total ? Math.round((n / total) * 100) : 0) + "%"; }

// A long path keeps its end: the file name and the line number are the useful part.
export function tailText(s, max) {
  s = String(s);
  return s.length > max ? "…" + s.slice(s.length - (max - 1)) : s;
}
// A location: the end of the path is shown, the full value is the title.
// `shown` is the text to show (a path relative to the scan root); the title keeps the full location.
export function locEl(loc, cls, max, shown) {
  return el("span", { class: "loc" + (cls ? " " + cls : ""), title: String(loc) }, tailText(shown || loc, max || 48));
}

// Where a block of the page comes from. Only the attestation is signed, and this page checks no signature.
const SOURCE_TEXT = {
  attestation: "From the attestation",
  results: "From results.json, not signed",
  migration: "From migration.json, not signed",
};
export function sourceTag(source) {
  return el("div", { class: "source source-" + source }, SOURCE_TEXT[source] || "Source not stated");
}

// A count with its unit, so a reader never mixes primitives with findings.
export function plural(n, one, many) { return n + " " + (n === 1 ? one : many); }

// Each value of a loaded file with its path ("subject.path", "controls[2].source"), as text. A list of
// plain values is one row; a list of objects gives one group of rows for each object (counted from 1).
// The keys in `skip` are shown by a view of their own.
export function flatFields(obj, skip) {
  const rows = [], skipSet = new Set(skip || []);
  (function walk(v, path) {
    if (v !== null && typeof v === "object" && !Array.isArray(v)) {
      for (const k of Object.keys(v)) { if (!path && skipSet.has(k)) continue; walk(v[k], path ? path + "." + k : k); }
    } else if (Array.isArray(v) && v.some(function (x) { return x !== null && typeof x === "object"; })) {
      v.forEach(function (x, i) { walk(x, path + "[" + (i + 1) + "]"); });
    } else if (Array.isArray(v)) {
      rows.push([path, v.map(String).join(", ")]);
    } else {
      rows.push([path, String(v)]);
    }
  })(obj, "");
  return rows;
}
