// Deadlines: the years that matter for the plan, from the risk inputs of the scan.
import { el } from "./dom.js";
import { deadlineTimeline } from "./model.js";
import { sourceTag, plural } from "./ui.js";

const ROLE = { "key-establishment": "Key establishment deadline", signature: "Signature deadline" };

function item(year, title, body) {
  return el("li", { class: "tl-item" }, el("div", { class: "tl-year m" }, String(year)),
    el("div", { class: "tl-body" }, el("div", { class: "tl-title" }, title), body));
}

export function render(m, r, act) {
  const tl = deadlineTimeline(m);
  const page = el("div", { class: "page" });
  page.appendChild(el("div", { class: "page-head" },
    el("h1", { class: "h-title", tabindex: "-1" }, "Deadlines"),
    el("p", { class: "h-sub" }, "The two deadlines of the exposure score and the expiry of each classical certificate, by year. A finding with no stated role has the key-establishment deadline, as in the score.")));
  page.appendChild(sourceTag("results"));
  if (!tl.stated) {
    page.appendChild(el("p", { class: "h-sub" }, "The loaded scan states no risk inputs, so this page shows no year. Load the results.json of asc pq-scan --format json, or open the page with asc dashboard."));
    return page;
  }
  if (tl.source) page.appendChild(el("p", { class: "h-sub" }, "Deadline years from: " + tl.source + "."));
  const list = el("ol", { class: "timeline" });
  tl.events.forEach(function (e) {
    if (e.kind === "now") {
      list.appendChild(item(e.year, "Scan year", el("p", { class: "tl-text" }, "The year of the scan. The exposure score counts from here.")));
    } else if (e.kind === "profile") {
      list.appendChild(item(e.year, e.title, el("p", { class: "tl-text" }, "From the report-only profile of the scan.")));
    } else if (e.kind === "deadline") {
      const text = plural(e.findings, "finding", "findings") + " in source, certificates and settings to migrate by then" +
        (e.unknown ? ". " + plural(e.unknown, "of them has no stated role", "of them have no stated role") : "") + ".";
      list.appendChild(item(e.year, ROLE[e.role], el("p", { class: "tl-text" }, text)));
    } else {
      const certs = el("ul", { class: "plan-list" });
      e.certs.forEach(function (c) {
        certs.appendChild(el("li", null, el("button", { class: "link", "data-open": c.assetId, onClick: function () { act.go({ item: c.assetId }); } }, c.subject)));
      });
      list.appendChild(item(e.year, plural(e.certs.length, "certificate expires", "certificates expire") +
        (e.afterSignatureDeadline ? ", after the signature deadline" : ""), certs));
    }
  });
  page.appendChild(list);
  return page;
}
