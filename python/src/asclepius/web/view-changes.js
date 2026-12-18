// Changes: new, unchanged and fixed findings against the baseline of the scan (`gating.baseline`).
import { el } from "./dom.js";
import { baselineChanges } from "./model.js";
import { statCard, dotEl, riskTone, locEl, sourceTag, plural } from "./ui.js";

export function render(m, r, act) {
  const ch = baselineChanges(m);
  const page = el("div", { class: "page" });
  page.appendChild(el("div", { class: "page-head" },
    el("h1", { class: "h-title", tabindex: "-1" }, "Changes"),
    el("p", { class: "h-sub" }, "New, unchanged and fixed findings against a baseline file: the progress of the migration since the baseline was written.")));
  if (!ch.stated) {
    page.appendChild(el("p", { class: "h-sub" }, "The loaded scan has no baseline. Write one, then compare a later scan with it:"));
    page.appendChild(el("pre", { class: "plan-text" },
      "asc pq-scan . --write-baseline asclepius-baseline.json\nasc dashboard . --baseline asclepius-baseline.json"));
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
  return page;
}
