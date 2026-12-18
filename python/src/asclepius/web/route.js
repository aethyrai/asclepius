// The address (URL hash) and the state of the page, in both directions. Pure: no DOM, no window.
// A value that does not parse gives the default; parse never throws.
export const VIEWS = ["overview", "exposure", "migration", "certificates", "deadlines", "changes", "evidence"];
const RISKS = ["all", "shor", "grover"];
export const DEFAULTS = Object.freeze({ view: "overview", risk: "all", module: "ALL", all: false, item: null });

function decode(s) {
  try { return decodeURIComponent(s.replace(/\+/g, " ")); } catch { return null; }
}

export function parse(hash) {
  const raw = String(hash || "").replace(/^#/, "");
  const q = raw.indexOf("?");
  const view = q < 0 ? raw : raw.slice(0, q);
  const out = { ...DEFAULTS, view: VIEWS.includes(view) ? view : DEFAULTS.view };
  if (q < 0) return out;
  for (const pair of raw.slice(q + 1).split("&")) {
    const eq = pair.indexOf("=");
    if (eq < 1) continue;
    const key = pair.slice(0, eq), value = decode(pair.slice(eq + 1));
    if (value === null) continue;
    if (key === "risk" && RISKS.includes(value)) out.risk = value;
    else if (key === "module" && value) out.module = value;
    else if (key === "all" && (value === "0" || value === "1")) out.all = value === "1";
    else if (key === "item" && value) out.item = value;
  }
  return out;
}

export function format(route) {
  const r = { ...DEFAULTS, ...route };
  const q = [];
  if (r.risk !== DEFAULTS.risk) q.push("risk=" + encodeURIComponent(r.risk));
  if (r.module !== DEFAULTS.module) q.push("module=" + encodeURIComponent(r.module));
  if (r.all) q.push("all=1");
  if (r.item) q.push("item=" + encodeURIComponent(r.item));
  return "#" + r.view + (q.length ? "?" + q.join("&") : "");
}
