// Certificates: one card for each certificate that the scan parsed (its `certificate` record).
import { el } from "./dom.js";
import { certInventory, signatureDeadline } from "./model.js";
import { statCard, dotEl, riskTone, locEl, sourceTag, plural, kvRow } from "./ui.js";

function day(v) { return /^[0-9]{4}-[0-9]{2}-[0-9]{2}/.test(v) ? v.slice(0, 10) : v; }

export function render(m, r, act) {
  const rows = certInventory(m), deadline = signatureDeadline(m);
  const page = el("div", { class: "page" });
  page.appendChild(el("div", { class: "page-head" },
    el("h1", { class: "h-title", tabindex: "-1" }, "Certificates"),
    el("p", { class: "h-sub" }, "Each certificate that the scan parsed, by fingerprint. A team re-issues certificates one by one, so each has its own card: a classical certificate first, then the one that stays valid longest.")));
  page.appendChild(sourceTag(m.inventorySource || "results"));
  if (!rows.length) {
    page.appendChild(el("p", { class: "h-sub" }, "No certificate in the loaded scan. The scan reads certificate files (.pem, .crt, .cer, .der, PKCS#7, PKCS#12) and certificates inside text files when the certificate parser is installed."));
    return page;
  }
  const classical = rows.filter(function (c) { return c.classical; }).length;
  const past = rows.filter(function (c) { return c.pastDeadline; }).length;
  page.appendChild(el("div", { class: "stats" },
    statCard("Certificates", rows.length, "accent", plural(rows.length, "certificate", "certificates")),
    statCard("Classical", classical, "shor", plural(classical, "to re-issue", "to re-issue")),
    statCard("Valid after the signature deadline", past, "grover", deadline === null ? "no deadline stated" : "deadline " + deadline)));
  const list = el("div", { class: "cert-list" });
  rows.forEach(function (c) {
    const tone = riskTone(c.risk);
    const valid = day(c.notBefore) + " to " + day(c.notAfter) + (c.pastDeadline ? ", valid after the signature deadline (" + deadline + ")" : "");
    const locs = el("ul", { class: "plan-list m" });
    c.locations.forEach(function (l) { locs.appendChild(el("li", null, locEl(l.location, null, 72, l.display))); });
    list.appendChild(el("article", { class: "cert-card edge-" + tone + (r.item === c.assetId ? " marked" : "") },
      el("div", { class: "card-head" },
        el("button", { class: "cell-name link", "data-open": c.assetId, onClick: function () { act.go({ item: c.assetId }); } }, c.subject),
        el("span", { class: "row" }, dotEl(tone), el("span", { class: "cell-risk t-" + tone }, c.risk.label))),
      kvRow("Issuer", (c.selfSigned ? "self-signed, " : "") + c.issuer),
      kvRow("Key", c.key),
      kvRow("Signature algorithm", c.signatureAlgorithm),
      kvRow("Valid", valid),
      kvRow("Serial", c.serial),
      kvRow("SHA-256", c.sha256),
      locs));
  });
  page.appendChild(list);
  return page;
}
