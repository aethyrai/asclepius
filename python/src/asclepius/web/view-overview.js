// Overview: the determination, its evidence status and its scope, for a reader who checks the result.
// Each value is a field of a loaded file. Each count links to the list behind it.
import { el } from "./dom.js";
import { statusOf, coverageLimits } from "./model.js";
import { lbl, dotEl, sourceTag, plural, pct } from "./ui.js";
import { moduleStatement } from "./integrity.js";

const WORD = {
  "ready": { title: "Quantum-ready", tone: "safe", mark: "✓" },
  "not-ready": { title: "Not quantum-ready", tone: "shor", mark: "✗" },
  "not-certified": { title: "Not certified", tone: "grover", mark: "!" },
  "no-finding": { title: "No quantum-vulnerable finding in the stated scope", tone: "muted", mark: "·" },
  "scope-not-stated": { title: "Scope not stated", tone: "muted", mark: "?" },
};

export function render(m, _route, act) {
  const st = statusOf(m), w = WORD[st.word], a = m.attestation;
  const page = el("div", { class: "page" });
  page.appendChild(el("div", { class: "page-head" },
    el("h1", { class: "h-title", tabindex: "-1" }, "Overview"),
    el("p", { class: "h-sub" }, "The determination, what it rests on, and what the scan did not cover. Each number opens the list behind it.")));

  const grid = el("div", { class: "ov-grid" });
  grid.appendChild(determination(st, w, a, act));
  grid.appendChild(counts(m, act));
  page.appendChild(grid);
  page.appendChild(scope(m, st, act));
  return page;
}

function determination(st, w, a, act) {
  const card = el("section", { class: "ov-card ov-verdict edge-top-" + w.tone, "aria-labelledby": "ov-verdict-title" },
    sourceTag(st.source),
    el("div", { class: "ov-verdict-row" },
      el("span", { class: "ov-mark t-" + w.tone, "aria-hidden": "true" }, w.mark),
      el("h2", { class: "ov-verdict-title t-" + w.tone, id: "ov-verdict-title" }, w.title)));

  if (a) {
    const subj = a.subject || {}, signer = a.signer || {};
    const files = typeof subj.files_scanned === "number" ? plural(subj.files_scanned, "file", "files") + " scanned" : "file count not stated";
    const who = signer.algorithm || signer.key_id
      ? "The file names the algorithm " + (signer.algorithm || "(not stated)") + " and the key " + (signer.key_id || "(not stated)")
      : "The file states no signer (made without --public)";
    card.appendChild(el("p", { class: "ov-line" },
      (subj.path || "subject not stated") + ", " + files + ". " + who + ", and the time " + (a.timestamp || "not stated") + "."));
    card.appendChild(el("p", { class: "ov-line" }, "Signing module, as stated by the file: " + moduleStatement(a).summary + "."));
    card.appendChild(el("p", { class: "ov-evidence" }, "As stated by the loaded file. This page does not check the signature. Run ",
      el("code", { class: "m" }, "asc verify attestation.json --key <public key>"), " to check it."));
    card.appendChild(el("div", { class: "ov-actions" },
      el("button", { class: "btn btn-outline", onClick: function () { act.go({ view: "evidence", item: null }); } }, "Open the evidence")));
  } else {
    card.appendChild(el("p", { class: "ov-line" }, "Unsigned: no attestation is loaded. The page shows the scan result only."));
    card.appendChild(el("p", { class: "ov-evidence" }, "To sign the determination, run ",
      el("code", { class: "m" }, "asc attest ./repo --secret k.sec --public k.pub"),
      ". It writes attestation.json, attestation.json.sig and attestation.cbom.json."));
  }

  if (st.reasons.length) {
    const why = el("ul", { class: "ov-blockers" });
    st.reasons.forEach(function (r) {
      why.appendChild(el("li", null, el("span", { class: "ov-blocker-count t-shor" }, String(r.count)), " ", r.label,
        r.findings !== r.count ? el("span", { class: "ov-blocker-sample" }, plural(r.findings, "finding", "findings") + " in all") : null));
    });
    card.appendChild(el("div", { class: "ov-block" },
      el("h3", { class: "ov-h3" }, "Why it is not quantum-ready"),
      why,
      el("div", { class: "ov-actions" },
        el("button", { class: "btn btn-outline", onClick: function () { act.go({ view: "exposure", risk: "shor", item: null }); } },
          "Open the Shor-breakable list"))));
  }

  if (st.blockers.length) {
    const list = el("ul", { class: "ov-blockers" });
    st.blockers.forEach(function (b) {
      list.appendChild(el("li", null, el("span", { class: "ov-blocker-count t-grover" }, String(b.count)), " ", b.label,
        b.sample.length ? el("span", { class: "m ov-blocker-sample" }, b.sample.slice(0, 3).join(", ") + (b.count > 3 ? ", …" : "")) : null,
        b.key === "suppressed" ? el("span", { class: "ov-blocker-sample" }, "The daily scan honours the marker. A signed statement does not.") : null));
    });
    card.appendChild(el("div", { class: "ov-block" },
      el("h3", { class: "ov-h3" }, "Why it is not certified"),
      el("p", { class: "ov-note" }, "A readiness claim needs none of these. The signed attestation is not ready while any of them is present."),
      list));
  }
  return card;
}

function counts(m, act) {
  const total = m.counts.shor + m.counts.grover + m.counts.safe;
  const box = el("section", { class: "ov-card ov-counts", "aria-labelledby": "ov-counts-title" },
    sourceTag(m.inventorySource || "results"),
    el("h2", { class: "ov-h2", id: "ov-counts-title" }, "Inventory"),
    el("p", { class: "ov-note" }, plural(m.findingsTotal, "finding", "findings") + " in " +
      plural(m.assets.length, "primitive", "primitives") + "." + setAsideNote(m) + " A primitive is one algorithm; it can occur at many lines."));
  const rows = [
    { tone: "shor", label: "Shor-breakable", n: m.counts.shor, go: { view: "exposure", risk: "shor", item: null } },
    { tone: "grover", label: "Grover-weakened", n: m.counts.grover, go: { view: "exposure", risk: "grover", item: null } },
    { tone: "safe", label: "Post-quantum algorithms in use", n: m.counts.safe, go: { view: "migration", module: "ALL", item: null } },
    { tone: "dep", label: "Dependencies that provide classical crypto", n: m.counts.dep, go: { view: "migration", module: "ALL", item: null } },
  ];
  const list = el("div", { class: "ov-count-list" });
  rows.forEach(function (c) {
    list.appendChild(el("button", { class: "ov-count", onClick: function () { act.go(c.go); } },
      dotEl(c.tone), el("span", { class: "ov-count-n t-" + c.tone }, String(c.n)),
      el("span", { class: "ov-count-label" }, c.label + " (" + (c.n === 1 ? "primitive" : "primitives") + ")"),
      el("span", { class: "ov-go", "aria-hidden": "true" }, "›")));
  });
  box.appendChild(list);
  box.appendChild(el("div", { class: "ov-share" },
    lbl("PQ-safe share of the algorithms. Dependencies are not counted"),
    total === 0
      ? el("p", { class: "ov-note" }, "No primitive in the inventory.")
      : el("div", { class: "fw-meter" },
          el("div", { class: "bar6" }, el("div", { class: "bar6-fill seg-safe", vars: { "--w": pct(m.counts.safe, total) } })),
          el("div", { class: "m small muted" }, m.counts.safe + " of " + plural(total, "algorithm", "algorithms")))));
  return box;
}

function scope(m, st, act) {
  const c = m.coverage;
  const box = el("section", { class: "ov-card ov-scope", "aria-labelledby": "ov-scope-title" });
  if (!c) {
    box.appendChild(sourceTag(m.inventorySource || "results"));
    box.appendChild(el("h2", { class: "ov-h2", id: "ov-scope-title" }, "Scope not stated"));
    box.appendChild(el("p", { class: "ov-note" }, "The loaded result does not state what the scan covered. It is a file of an earlier version. Run ",
      el("code", { class: "m" }, "asc pq-scan ./repo --format json"), " again for a result that states its scope."));
    return box;
  }
  const subjectPath = m.attestation && m.attestation.subject ? m.attestation.subject.path : null;
  const classes = Array.isArray(c.excluded_classes) ? c.excluded_classes.length : 0;
  box.appendChild(sourceTag(m.coverageSource));
  box.appendChild(el("h2", { class: "ov-h2", id: "ov-scope-title" }, "Scope"));
  box.appendChild(el("p", { class: "ov-line" },
    (subjectPath ? subjectPath + ": " : "") + "the scan does not cover " + plural(classes, "class", "classes") + " of content" +
    (st.blockers.length ? ", and " + plural(st.blockers.length, "part of the scan is", "parts of the scan are") + " not certified" : "") + "."));
  coverageLimits(c).forEach(function (l) { box.appendChild(el("p", { class: "ov-note" }, l.label + ": " + l.value + ".")); });
  box.appendChild(el("button", { class: "btn btn-quiet", onClick: function () { act.go({ view: "evidence", item: null }); } }, "Open the full scope"));
  return box;
}

// The findings that a policy file set aside, as results.json states them: never a bare zero.
function setAsideNote(m) {
  const s = (m.inventorySource || "results") === "results" && m.result && m.result.gating ? m.result.gating.suppressed : 0;
  const n = Number.isInteger(s) && s > 0 ? s : 0;
  return n > 0 ? " " + n + " more " + (n === 1 ? "finding was" : "findings were") + " set aside by a policy file (results.json states it)." : "";
}
