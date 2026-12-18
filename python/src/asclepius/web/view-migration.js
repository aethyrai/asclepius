// Migration: the inventory by transition state, filtered by module.
import { el } from "./dom.js";
import { relLocation, fixTypeText } from "./model.js";
import { profileCard, planProfile } from "./profile.js";
import { dotEl, pct, locEl, sourceTag, plural, kvRow, lbl } from "./ui.js";

export function render(m, r, act) {
  const page = el("div", { class: "page" });
  page.appendChild(el("div", { class: "page-head" },
    el("h1", { class: "h-title", tabindex: "-1" }, "Migration"),
    el("p", { class: "h-sub" }, "The inventory by transition state. The targets are FIPS 203 (ML-KEM) for key establishment and FIPS 204 (ML-DSA) for signatures. Open a card for its locations and the recommendation.")));
  page.appendChild(sourceTag(m.inventorySource || "results"));

  const total = m.counts.shor + m.counts.grover + m.counts.safe;
  page.appendChild(el("div", { class: "meter-card" },
    el("div", { class: "meter-head" },
      el("div", { class: "meter-lead" },
        el("div", { class: "meter-pct" }, m.transitionPct + "%"),
        el("div", { class: "meter-label" }, "PQ-safe share of the algorithms, by primitive. Dependencies are not counted")),
      el("div", { class: "meter-legend" },
        el("span", { class: "t-shor" }, m.counts.shor + " Shor-breakable"),
        el("span", { class: "t-grover" }, m.counts.grover + " Grover-weakened"),
        el("span", { class: "t-safe" }, m.counts.safe + " post-quantum"))),
    el("div", { class: "meter", role: "img", "aria-label": m.counts.safe + " post-quantum, " + m.counts.grover + " Grover-weakened, " + m.counts.shor + " Shor-breakable primitives" },
      el("div", { class: "seg seg-safe", vars: { "--w": pct(m.counts.safe, total) } }),
      el("div", { class: "seg seg-grover", vars: { "--w": pct(m.counts.grover, total) } }),
      el("div", { class: "seg seg-shor", vars: { "--w": pct(m.counts.shor, total) } }))));

  const pc = profileCard(m.profile);
  if (pc) page.appendChild(pc);

  const chips = el("div", { class: "chips chips-loose", role: "group", "aria-label": "Filter by module" });
  m.modules.forEach(function (n) {
    chips.appendChild(el("button", { class: "chip" + (r.module === n ? " on" : ""), "data-focus": "module-" + n, "aria-pressed": r.module === n ? "true" : "false",
      onClick: function () { act.go({ module: n, item: null }); } }, n === "ALL" ? "All modules" : n));
  });
  page.appendChild(chips);

  const inMod = function (a) { return r.module === "ALL" || a.moduleList.indexOf(r.module) >= 0; };
  const board = el("div", { class: "board" });
  board.appendChild(migCol(r, act, "Shor-breakable", "shor", m.vuln.filter(inMod)));
  board.appendChild(migCol(r, act, "Grover-weakened", "grover", m.weak.filter(inMod)));
  board.appendChild(migCol(r, act, "Post-quantum in use", "safe", m.safe.filter(inMod)));
  board.appendChild(migCol(r, act, "Dependencies", "dep", m.dep.filter(inMod)));
  page.appendChild(board);
  page.appendChild(plan(m));
  return page;
}

// The plan of `asc migrate`, from migration.json (not signed). Each value is a field of the file; the
// section text is the Markdown that the tool writes, shown as text.
function plan(m) {
  const p = m.migration;
  const box = el("section", { class: "plan", "aria-labelledby": "plan-title" },
    el("h2", { class: "h-title plan-title", id: "plan-title" }, "Migration plan"));
  if (!p) {
    box.appendChild(el("p", { class: "h-sub" }, "No migration.json is loaded. Run ", el("code", { class: "m" }, "asc migrate ./repo"),
      ", or open the page with asc dashboard, which writes it beside the scan result."));
    return box;
  }
  box.appendChild(sourceTag("migration"));
  box.appendChild(el("p", { class: "h-sub" }, (p.path || "") + (p.framework ? ", in the section order of " + p.framework : "") + ". " + (p.exposure_summary || "")));
  const counts = p.counts || {};
  box.appendChild(el("p", { class: "h-sub" }, plural(counts.families || 0, "family", "families") + " to migrate, " +
    plural(counts.actionable || 0, "location", "locations") + " in source, " + plural(counts.mentions || 0, "mention", "mentions") +
    " elsewhere. Languages: " + ((p.languages || []).join(", ") || "none") + ". Version " + (p.version || "not stated") + "."));
  if (fixTypeText(counts.fix_types)) box.appendChild(el("p", { class: "h-sub" }, "Work by kind of change: " + fixTypeText(counts.fix_types) + "."));

  (p.primitives || []).forEach(function (pr) {
    const ex = pr.exposure || {}, rec = pr.recommendation || {};
    const card = el("article", { class: "plan-card", "aria-label": String(pr.family) },
      el("h3", { class: "fw-name" }, String(pr.family)),
      el("p", { class: "fw-sub" }, (ex.exposure_years === null || ex.exposure_years === undefined ? "no score" : (ex.exposure_years > 0 ? "+" : "") + ex.exposure_years + " years past the deadline") + ", role " + (ex.role || "not stated") +
        ". " + plural((pr.locations || []).length, "location", "locations") + ". Languages: " + ((pr.languages || []).join(", ") || "none") + "."));
    const targets = el("ul", { class: "plan-list" });
    (pr.target || []).forEach(function (t) {
      targets.appendChild(el("li", null, t.kind + ": " + t.classical + " → " + t.pq_target + (t.hybrid ? " (hybrid " + t.hybrid + ")" : "") + ", strong " + t.strong_target));
    });
    card.appendChild(targets);
    if (fixTypeText(pr.fix_types)) card.appendChild(kvRow("Kind of change", fixTypeText(pr.fix_types)));
    if (rec.summary) card.appendChild(el("p", { class: "fw-text" }, rec.summary));
    if (rec.extra) card.appendChild(el("p", { class: "fw-text" }, rec.extra));
    if (rec.transition) card.appendChild(el("p", { class: "h-sub fw-text" }, rec.transition));
    if ((rec.steps || []).length) {
      const steps = el("ol", { class: "plan-list" });
      rec.steps.forEach(function (st) { steps.appendChild(el("li", null, String(st))); });
      card.appendChild(steps);
    }
    (rec.libraries || []).forEach(function (lib) { card.appendChild(kvRow(lib.language + " library", lib.name + ": " + lib.install + " (in " + lib.manifest + ")")); });
    const locs = el("ul", { class: "plan-list m" });
    (pr.locations || []).forEach(function (l) { locs.appendChild(el("li", null, locEl(l, null, 72, relLocation(l, m.meta.roots)))); });
    card.appendChild(locs);
    box.appendChild(card);
  });

  const pp = planProfile(p.profile);
  if (pp) box.appendChild(pp);

  const extra = el("div", { class: "plan-card" }, el("h3", { class: "fw-name" }, "Dependencies and settings"));
  (p.dependencies || []).forEach(function (d) { extra.appendChild(kvRow(String(d.detail), relLocation(d.location, m.meta.roots))); });
  (p.tls_settings || []).forEach(function (d) { extra.appendChild(kvRow(String(d.detail), relLocation(d.location, m.meta.roots))); });
  if (!(p.dependencies || []).length && !(p.tls_settings || []).length) extra.appendChild(el("p", { class: "fw-sub" }, "None in the plan."));
  box.appendChild(extra);

  if ((p.sections || []).length) {
    box.appendChild(el("h3", { class: "plan-sub" }, "Plan sections"));
    p.sections.forEach(function (sec) {
      box.appendChild(el("details", { class: "plan-section" },
        el("summary", null, String(sec.title), el("span", { class: "badge " + (sec.filled ? "t-safe" : "t-grover") }, sec.filled ? "filled from the scan" : "for the owner to fill")),
        el("pre", { class: "plan-text" }, String(sec.text))));
    });
  }

  if ((p.samples || []).length) {
    box.appendChild(el("h3", { class: "plan-sub" }, "Code samples"));
    box.appendChild(el("p", { class: "h-sub" }, "Review before use: a starting skeleton, not wired into your build."));
    p.samples.forEach(function (sm) {
      box.appendChild(el("details", { class: "plan-section" },
        el("summary", null, sm.language + ": " + sm.library),
        kvRow("Install", String(sm.install)), kvRow("Manifest", String(sm.manifest)), kvRow("File", sm.file ? String(sm.file) : "no template for this language"),
        sm.code ? el("pre", { class: "plan-text" }, String(sm.code)) : null));
    });
  }
  return box;
}

function migCol(r, act, title, tone, assets) {
  const body = el("div", { class: "body" });
  if (!assets.length) body.appendChild(el("div", { class: "muted col-empty" }, "None in this module."));
  assets.forEach(function (a) {
    body.appendChild(el("button", { class: "card edge-" + tone + (r.item === a.id ? " marked" : ""), "data-open": a.id, onClick: function () { act.go({ item: a.id }); } },
      el("div", { class: "card-head" },
        el("div", { class: "card-name" }, a.name),
        a.risk.key === "safe" ? el("span", { class: "tick", "aria-label": "post-quantum" }, "✓") : null),
      el("div", { class: "m muted card-loc" }, locEl(a.occurrences[0].location, null, 36, a.occurrences[0].display), a.count > 1 ? " +" + (a.count - 1) : ""),
      el("div", { class: "card-tags" },
        el("span", { class: "pill" }, a.moduleList[0] || a.ecosystem || "src"),
        a.risk.key === "shor" || a.risk.key === "grover" ? el("span", { class: "m card-target" }, "Target: " + a.target) : null)));
  });
  return el("section", { class: "col", "aria-label": title },
    el("div", { class: "head" }, dotEl(tone),
      el("h2", { class: "col-title t-" + tone }, title),
      el("div", { class: "grow" }), el("div", { class: "m t-dim", title: plural(assets.length, "primitive", "primitives") }, String(assets.length))),
    body);
}
