// The frame around the views: the top bar with the tabs, the banner and the footer.
import { el } from "./dom.js";
import { dotEl, tailText } from "./ui.js";

const TABS = [
  { key: "overview", label: "Overview" },
  { key: "exposure", label: "Exposure" },
  { key: "migration", label: "Migration" },
  { key: "certificates", label: "Certificates" },
  { key: "deadlines", label: "Deadlines" },
  { key: "changes", label: "Changes" },
  { key: "evidence", label: "Evidence" },
];

export function topbar(m, r, act) {
  const a = m.attestation;
  const subject = a && a.subject ? a.subject.path : null;
  const nav = el("nav", { class: "tabs", "aria-label": "Views" });
  TABS.forEach(function (t) {
    const count = t.key === "exposure" ? m.counts.shor + m.counts.grover : null;
    nav.appendChild(el("button", { class: "tab" + (r.view === t.key ? " on" : ""), "data-focus": "tab-" + t.key, "aria-current": r.view === t.key ? "page" : null,
      onClick: function () { act.go({ view: t.key, item: null }); } },
      t.label, count !== null ? el("span", { class: "tab-count" + (count > 0 ? " t-shor" : "") }, String(count)) : null));
  });
  return el("header", { class: "top" },
    el("div", { class: "brand" },
      el("div", { class: "mark", "aria-hidden": "true" }, el("i"), el("s")),
      el("div", null, el("div", { class: "brand-name" }, "asclepius"),
        el("div", { class: "brand-sub m", title: subject || "" }, subject ? tailText(subject, 28) : (a ? "attestation loaded" : "scan result, unsigned")))),
    nav,
    el("div", { class: "grow" }),
    el("button", { class: "btn btn-outline", onClick: act.pickFiles }, "Load scan"),
    el("button", { class: "btn btn-ghost", "data-open": "integrity-top", onClick: act.openIntegrity }, dotEl("current"), "Integrity check"));
}

// Two files that do not describe the same scan: a warning on every view, never dismissed. A syntax-tree
// scan of the same tree: information with the number, on every view.
export function mismatch(m) {
  const x = m.cross;
  if (!x) return null;
  if (x.ok && x.policyInfo) {
    return el("div", { class: "banner info" }, dotEl("grover"),
      el("div", { class: "banner-text" }, "results.json states that a policy file set aside " + x.policyInfo + " findings. " +
        x.onlyInAttestation.length + " findings are only in the attestation. The determination comes from the attestation."));
  }
  if (x.ok && x.astInfo) {
    return el("div", { class: "banner info" }, dotEl("grover"),
      el("div", { class: "banner-text" }, "results.json is from a syntax-tree scan (pq-scan --ast). It differs from the attestation in " +
        x.astInfo + (x.astInfo === 1 ? " finding" : " findings") + ", all in .py files of the same tree. The determination comes from the attestation."));
  }
  if (x.ok) return null;
  const why = x.astScan ? "results.json is from a syntax-tree scan (pq-scan --ast), which does not explain this difference. " : "";
  return el("div", { class: "banner warn" },
    dotEl("shor"), el("div", { class: "banner-title t-shor" }, "The scan file and the attestation do not describe the same scan."),
    el("div", { class: "banner-text" }, why + "The determination comes from the attestation only. Open the integrity check for the difference."));
}

// A served file that the page cannot use: named, with the reason. The page shows no sample in its place.
export function problemsBanner(problems) {
  if (!problems || !problems.length) return null;
  return el("div", { class: "banner warn" }, dotEl("shor"),
    el("div", { class: "banner-text" }, problems.map(function (p) { return p.file + " could not be read: " + p.reason + "."; }).join(" ") +
      " The page shows the other files only."));
}

export function banner(S, act) {
  if (!S.banner || S.source !== "sample") return null;
  return el("div", { class: "banner info" },
    dotEl("accent"), el("div", { class: "banner-title t-accent" }, "Sample scan"),
    el("div", { class: "banner-text" }, "Real asclepius output over a test tree. Load your own results.json to replace it."),
    el("div", { class: "grow" }),
    el("button", { class: "chip", onClick: act.pickFiles }, "Load scan"),
    el("button", { class: "x", "aria-label": "Dismiss", onClick: act.dismissBanner }, "✕"));
}

export function footer(m) {
  const v = m.meta && m.meta.version ? "asclepius " + m.meta.version + ". " : "";
  return el("footer", { class: "foot" }, v + "This page makes no network request. It shows the loaded files and checks no signature.");
}
