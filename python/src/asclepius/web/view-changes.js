// Changes: new, unchanged and fixed findings against the baseline of the scan (`gating.baseline`).
import { el } from "./dom.js";
import { baselineChanges } from "./model.js";
import { statCard, dotEl, riskTone, locEl, sourceTag, plural } from "./ui.js";

// The status file of the scan (`tracking`): the decisions of the team, never a gate.
function trackingBlock(t) {
  const box = el("section", { class: "plan", "aria-labelledby": "tracking-title" },
    el("h2", { class: "h-title plan-title", id: "tracking-title" }, "Status file"));
  if (!t) {
    box.appendChild(el("p", { class: "h-sub" }, "The loaded scan has no status file. Write one, set the state, owner and note of each finding, then show it:"));
    box.appendChild(el("pre", { class: "plan-text" },
      "asc pq-scan . --write-status asclepius-status.yml\nasc dashboard . --status asclepius-status.yml"));
    return box;
  }
  const n = function (v) { return Number.isInteger(v) && v >= 0 ? v : 0; };
  box.appendChild(sourceTag("results"));
  box.appendChild(el("p", { class: "h-sub" }, String(t.path) + " (" + String(t.sha256) + "), " + plural(n(t.entries), "entry", "entries") + ". A state is a decision of the team: it changes no gate and no readiness."));
  box.appendChild(el("div", { class: "stats" },
    statCard("Open", n(t.open), "shor", plural(n(t.open), "finding", "findings")),
    statCard("Accepted", n(t.accepted), "grover", plural(n(t.accepted), "finding", "findings")),
    statCard("In progress", n(t.in_progress), "accent", plural(n(t.in_progress), "finding", "findings"))));
  box.appendChild(el("p", { class: "h-sub" }, plural(n(t.done_but_found), "finding is", "findings are") + " marked done and still found by the scan. " +
    plural(n(t.not_found), "entry names", "entries name") + " a finding that the scan did not find (fixed, or moved to another file)."));
  return box;
}

export function render(m, r, act) {
  const ch = baselineChanges(m);
  const page = el("div", { class: "page" });
  page.appendChild(el("div", { class: "page-head" },
    el("h1", { class: "h-title", tabindex: "-1" }, "Changes"),
    el("p", { class: "h-sub" }, "New, unchanged and fixed findings against a baseline file: the progress of the migration since the baseline was written. Below: the state of each finding in the status file.")));
  if (!ch.stated) {
    page.appendChild(el("p", { class: "h-sub" }, "The loaded scan has no baseline. Write one, then compare a later scan with it:"));
    page.appendChild(el("pre", { class: "plan-text" },
      "asc pq-scan . --write-baseline asclepius-baseline.json\nasc dashboard . --baseline asclepius-baseline.json"));
    page.appendChild(trackingBlock(m.tracking));
    return page;
  }
  page.appendChild(sourceTag("results"));
  page.appendChild(el("p", { class: "h-sub" }, "Against the baseline " + ch.path + "."));
  page.appendChild(el("div", { class: "stats" },
    statCard("New", ch.counts.new, "shor", plural(ch.counts.new, "new finding", "new findings")),
    statCard("Unchanged", ch.counts.unchanged, "grover", plural(ch.counts.unchanged, "unchanged finding", "unchanged findings")),
    statCard("Fixed", ch.counts.fixed, "safe", plural(ch.counts.fixed, "fixed finding", "fixed findings"))));
  const list = el("ul", { class: "change-list" });
  if (!ch.items.length) list.appendChild(el("li", { class: "muted" }, "No new finding."));
  ch.items.forEach(function (i) {
    const tone = riskTone(i.risk);
    list.appendChild(el("li", { class: "change-row" }, dotEl(tone),
      el("button", { class: "cell-name link", "data-open": i.assetId, onClick: function () { act.go({ item: i.assetId }); } }, i.name),
      locEl(i.location, "m muted", 64, i.display)));
  });
  page.appendChild(list);
  page.appendChild(trackingBlock(m.tracking));
  return page;
}
