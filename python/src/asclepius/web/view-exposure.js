// Exposure: the at-risk primitives, most exposed first (the exposure score of risk.py).
import { el } from "./dom.js";
import { exposureOrder } from "./model.js";
import { statCard, dotEl, riskTone, locEl, sourceTag, plural } from "./ui.js";

export function render(m, r, act) {
  const page = el("div", { class: "page" });
  page.appendChild(el("div", { class: "page-head" },
    el("h1", { class: "h-title", tabindex: "-1" }, "Exposure"),
    el("p", { class: "h-sub" }, "Most exposed first: the exposure score orders the list (years past the migration deadline; key establishment before signatures). Weakened primitives have no score and come last. Each row is a real ",
      el("span", { class: "m t-text2" }, "file:line"), " from the scan.")));
  page.appendChild(sourceTag(m.inventorySource || "results"));

  page.appendChild(el("div", { class: "stats" },
    statCard("Shor-breakable", m.counts.shor, "shor", plural(m.counts.shor, "primitive", "primitives")),
    statCard("Grover-weakened", m.counts.grover, "grover", plural(m.counts.grover, "primitive", "primitives")),
    statCard("Post-quantum in use", m.counts.safe, "safe", plural(m.counts.safe, "primitive", "primitives"))));

  // source and certificate findings by default; a mention in a document, a test or a lock file on request
  const tot = m.findingsTotal, live = m.findingsActionable, mentions = tot - live;
  page.appendChild(el("div", { class: "tier" },
    el("div", { class: "tier-text " + (r.all ? "t-muted" : "t-accent") },
      r.all
        ? "All " + plural(tot, "finding", "findings") + ", including " + plural(mentions, "mention", "mentions") + " in documents, tests and configuration"
        : plural(live, "finding", "findings") + " in source, certificates and settings. " + plural(mentions, "mention", "mentions") + " in documents, tests and configuration hidden."),
    el("button", { class: "chip" + (r.all ? " on" : ""), "data-focus": "show-all", "aria-pressed": r.all ? "true" : "false", onClick: function () { act.go({ all: !r.all, item: null }); } },
      r.all ? "Source only" : "Show all")));

  const atRisk = exposureOrder(m.vuln.concat(m.weak));
  const chipDef = [
    { key: "all", label: "All at risk", count: atRisk.length },
    { key: "shor", label: "Shor-breakable", count: m.counts.shor },
    { key: "grover", label: "Grover-weakened", count: m.counts.grover },
  ];
  const chips = el("div", { class: "chips chips-tight", role: "group", "aria-label": "Filter by risk" });
  chipDef.forEach(function (c) {
    chips.appendChild(el("button", { class: "chip" + (r.risk === c.key ? " on" : ""), "data-focus": "risk-" + c.key, "aria-pressed": r.risk === c.key ? "true" : "false", onClick: function () { act.go({ risk: c.key, item: null }); } },
      c.label, el("span", { class: "c" }, String(c.count))));
  });
  if (r.module !== "ALL") {
    chips.appendChild(el("button", { class: "chip on", "data-focus": "module-clear", onClick: function () { act.go({ module: "ALL", item: null }); } }, "Module: " + r.module, el("span", { class: "c" }, "✕")));
  }
  page.appendChild(chips);

  const n = function (a) { return r.all ? a.count : a.acount; };
  const rows = atRisk
    .filter(function (a) { return r.risk === "all" || a.risk.key === r.risk; })
    .filter(function (a) { return r.module === "ALL" || a.moduleList.indexOf(r.module) >= 0; })
    .filter(function (a) { return r.all || a.acount > 0; });

  const table = el("div", { class: "table", "aria-label": "At-risk primitives" });
  table.appendChild(el("div", { class: "thead", "aria-hidden": "true" },
    el("div", null, "#"), el("div", null, "Primitive"), el("div", null, "First location"),
    el("div", null, "Module"), el("div", null, "Risk"), el("div", null, "Exposure"), el("div", null, "Findings")));
  if (!rows.length) {
    table.appendChild(el("div", { class: "empty muted" }, "No at-risk primitive matches these filters."));
  }
  rows.forEach(function (a, i) {
    const cnt = n(a), tone = riskTone(a.risk), mod = a.moduleList[0];
    const row = el("div", { class: "trow" + (r.item === a.id ? " marked" : "") },
      el("div", { class: "m t-dim" }, String(i + 1).padStart(2, "0")),
      el("button", { class: "cell-name link", "data-open": a.id, onClick: function () { act.go({ item: a.id }); } }, a.name),
      el("div", { class: "m muted cell-loc" }, locEl(a.occurrences[0].location, null, 44, a.occurrences[0].display), cnt > 1 ? " +" + (cnt - 1) : ""),
      el("div", { class: "cell-mod" }, mod ? el("button", { class: "m link", title: "Show this module in Migration", onClick: function () { act.go({ view: "migration", module: mod, item: null }); } }, a.moduleList.join(", ")) : "—"),
      el("div", { class: "row" }, dotEl(tone), el("span", { class: "cell-risk t-" + tone }, a.risk.label)),
      el("div", { class: "m" }, a.exposureYears === null ? "no score" : (a.exposureYears > 0 ? "+" : "") + a.exposureYears + " y"),
      el("div", { class: "m t-dim" }, String(cnt)));
    table.appendChild(row);
  });
  page.appendChild(table);
  return page;
}
