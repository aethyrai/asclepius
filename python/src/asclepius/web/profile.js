// The report-only profile of a scan: the `profile` block and the `cnsa` status of each finding.
// The only module of the page that names the profile. The page shows these words only when a
// loaded file holds a profile block: the post-quantum share of the page is never called by its name.
import { el } from "./dom.js";
import { kvRow, lbl, plural } from "./ui.js";

const LABEL = {
  approved: "CNSA 2.0: approved",
  limited: "CNSA 2.0: approved for software and firmware signing only",
  "not-approved": "CNSA 2.0: not approved",
  unknown: "CNSA 2.0: not settled by the scan",
};
const NAME = { "cnsa-2.0": "CNSA 2.0 profile (report only)" };

export function statusTag(status) { return LABEL[status] || null; }
// The profile status of one finding of a loaded file, or null.
export function findingStatus(f) { return f && typeof f.cnsa === "string" && LABEL[f.cnsa] ? f.cnsa : null; }

function n(v) { return Number.isInteger(v) && v >= 0 ? v : 0; }

// The count block of results.json or the attestation.
export function profileCard(b) {
  if (!b || typeof b !== "object" || !NAME[b.name]) return null;
  const approved = n(b.approved) + n(b.limited), total = approved + n(b.not_approved) + n(b.unknown);
  return el("section", { class: "plan-card", "aria-label": NAME[b.name] },
    el("h2", { class: "fw-name" }, NAME[b.name]),
    el("p", { class: "fw-sub" }, approved + " of " + plural(total, "use", "uses") + " approved by its table: " +
      n(b.approved) + " approved, " + n(b.limited) + " approved for software and firmware signing only, " +
      n(b.not_approved) + " not approved, " + n(b.unknown) + " not settled by the scan."),
    el("p", { class: "fw-text" }, String(b.note || "")),
    el("p", { class: "h-sub fw-text" }, "Source: " + String(b.source || "not stated")));
}

// The profile part of migration.json: the targets of the table.
export function planProfile(p) {
  if (!p || typeof p !== "object" || !NAME[p.name]) return null;
  const card = el("article", { class: "plan-card", "aria-label": NAME[p.name] }, el("h3", { class: "fw-name" }, NAME[p.name]),
    el("p", { class: "fw-text" }, String(p.note || "")));
  (Array.isArray(p.targets) ? p.targets : []).forEach(function (t) { card.appendChild(kvRow(String(t.use), String(t.target))); });
  card.appendChild(lbl("Source: " + String(p.source || "not stated")));
  return card;
}
