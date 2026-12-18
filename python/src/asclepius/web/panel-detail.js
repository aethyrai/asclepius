// The detail panel of one primitive (a CBOM entry). The item comes from the address (`item=`).
import { el, frag } from "./dom.js";
import { CWE, FIX_LABEL, STATE_LABEL, fixTypeText } from "./model.js";
import { statusTag } from "./profile.js";
import { lbl, dotEl, kvRow, riskTone, locEl } from "./ui.js";

export function findAsset(m, id) {
  if (!id) return null;
  for (const a of m.assets) if (a.id === id) return a;
  return null;
}

// The entry of migration.json for an asset: the primitive that shares a location with it.
export function planEntry(m, a) {
  const p = m.migration;
  if (!p || !Array.isArray(p.primitives)) return null;
  const locs = new Set(a.occurrences.map(function (o) { return String(o.location); }));
  for (const pr of p.primitives) if ((pr.locations || []).some(function (l) { return locs.has(String(l)); })) return pr;
  return null;
}

function planBlock(m, a) {
  const pr = planEntry(m, a);
  if (!pr) return null;
  const block = el("div", { class: "section rec" }, lbl("In the migration plan (migration.json, not signed)", "t-accent"));
  (pr.target || []).forEach(function (t) {
    block.appendChild(el("p", { class: "rec-text" }, t.kind + ": " + t.classical + " → " + t.pq_target + (t.hybrid ? " (hybrid " + t.hybrid + ")" : "") + ", strong " + t.strong_target));
  });
  const langs = new Set(pr.languages || []);
  (m.migration.samples || []).filter(function (s) { return langs.has(s.language) && s.code; }).forEach(function (s) {
    block.appendChild(el("details", { class: "plan-section" },
      el("summary", null, "Code sample, " + s.language + " (" + s.library + "). Review before use."),
      el("pre", { class: "plan-text" }, String(s.code))));
  });
  return block;
}

// The inventory record of a parsed certificate (the `certificate` field of a finding).
export function certBlock(c) {
  const v = function (x) { return x === undefined || x === null ? "not stated" : String(x); };
  return el("div", { class: "occ-cert" },
    kvRow("Subject", v(c.subject)), kvRow("Issuer", v(c.issuer)),
    kvRow("Signed", c.self_signed === true ? "self-signed" : c.self_signed === false ? "by the issuer (not self-signed)" : "not stated"),
    kvRow("Valid", v(c.not_before) + " to " + v(c.not_after)),
    kvRow("Key", v(c.key)), kvRow("Signature algorithm", v(c.signature_algorithm)),
    kvRow("Serial", v(c.serial)), kvRow("SHA-256", v(c.sha256)));
}

export function render(m, r, act) {
  const a = findAsset(m, r.item);
  if (!a) return null;
  const tone = riskTone(a.risk), close = function () { act.closeItem(a.id); };
  const rec = a.sampleDetail.split(" — ").slice(1).join(" — ") || a.target;
  const occ = el("ul", { class: "occ" });
  a.occurrences.forEach(function (o) {
    const tags = [o.relevance, o.confidence !== "high" ? "confidence " + o.confidence : null, o.severity, o.ecosystem,
      o.packId ? "rules: " + o.packId : null, o.baselineStatus ? "baseline: " + o.baselineStatus : null,
      o.target ? "scan: " + o.target : null, o.fixType ? "fix: " + FIX_LABEL[o.fixType] : null, statusTag(o.profileStatus),
      o.transitive ? "transitive (lock file)" : null,
      o.exposureYears !== null ? (o.exposureYears > 0 ? "+" : "") + o.exposureYears + " y, " + o.exposureRole : null].filter(Boolean);
    occ.appendChild(el("li", { class: "occ-row" }, locEl(o.location, "m", 56, o.display), el("span", { class: "occ-tags" }, tags.join(" · ")),
      o.status ? el("div", { class: "occ-cert" }, kvRow("Status", STATE_LABEL[o.status.state] + (o.status.owner ? ", " + o.status.owner : "")),
        o.status.note ? kvRow("Note", o.status.note) : null) : null,
      o.fingerprint ? el("span", { class: "occ-tags m" }, "id " + o.fingerprint) : null,
      o.certificate ? certBlock(o.certificate) : null));
  });
  const cwes = (CWE[a.category] || []).join(", ") || "none";
  const exposure = a.exposureYears === null ? "no score (only key establishment and signatures are scored)"
    : (a.exposureYears > 0 ? "+" : "") + a.exposureYears + " years past the deadline, role " + a.exposureRole + " (sorts, does not gate)";
  const module = a.moduleList[0] || "ALL";
  return frag(
    el("div", { class: "overlay", onClick: close }),
    el("aside", { class: "drawer", role: "dialog", "aria-modal": "true", "aria-labelledby": "drawer-title" },
      el("div", { class: "drawer-head" },
        el("div", null, lbl("Inventory entry"), el("h2", { class: "drawer-title", id: "drawer-title" }, a.name)),
        el("button", { class: "x", "aria-label": "Close", onClick: close }, "✕")),
      el("div", { class: "drawer-body" },
        el("div", { class: "risk-band band-" + tone }, dotEl(tone), el("div", { class: "risk-band-label t-" + tone }, a.risk.label)),
        el("div", { class: "section" },
          kvRow("Family", a.family),
          kvRow("Category", a.category),
          kvRow("CWE", cwes),
          kvRow("Findings", String(a.count)),
          kvRow("Modules", a.moduleList.join(", ") || a.ecosystem || "none"),
          kvRow("Confidence", a.confidence),
          kvRow("Exposure", exposure),
          kvRow("Post-quantum target", a.target),
          fixTypeText(a.fixTypes) ? kvRow("Kind of change", fixTypeText(a.fixTypes)) : null),
        el("div", { class: "section" }, lbl("Where it occurs (file:line)"), occ),
        el("div", { class: "section rec" },
          lbl("Recommendation from the rule pack", "t-accent"),
          el("p", { class: "rec-text" }, rec)),
        planBlock(m, a)),
      el("div", { class: "drawer-foot" },
        r.view === "migration"
          ? el("button", { class: "btn btn-solid wide", onClick: function () { act.go({ view: "exposure", risk: "all", module: "ALL", item: a.id }); } }, "Show in Exposure")
          : el("button", { class: "btn btn-solid wide", onClick: function () { act.go({ view: "migration", module: module, item: a.id }); } }, "Show in Migration")))
  );
}
