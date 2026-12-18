// Evidence: the attestation as the loaded file states it, and the disclosed scope of the scan.
import { el } from "./dom.js";
import { coverageBlockers, coverageLimits } from "./model.js";
import { lbl, kvRow, sourceTag, plural, flatFields } from "./ui.js";
import { moduleStatement } from "./integrity.js";

// The signing module that the statement names. As the file states it: the page checks no signature.
const MODULE_TONE = { release: "safe", development: "grover", unknown: "shor-text", none: "grover" };
function moduleCard(a) {
  const s = moduleStatement(a);
  return el("section", { class: "fw", "aria-labelledby": "ev-module" },
    el("div", { class: "fw-head" },
      el("div", null, el("h3", { class: "fw-name", id: "ev-module" }, "Signing module, as stated by the file"),
        el("div", { class: "m fw-sub t-" + MODULE_TONE[s.state] }, s.summary))),
    s.fields.length ? el("div", { class: "kv-list" }, ...s.fields.map(function (f) { return kvRow(f[0], f[1]); })) : null,
    el("p", { class: "muted note" }, "This block is the signer's own statement: the key holder wrote it, and the signature covers it. This page does not check the signature. Run asc verify to check it."));
}

export function render(m, _route, act) {
  const a = m.attestation;
  const page = el("div", { class: "page" });
  page.appendChild(el("div", { class: "page-head" },
    el("h1", { class: "h-title", tabindex: "-1" }, "Evidence"),
    el("p", { class: "h-sub" }, "The attestation travels with its disclosed scope. An assessor checks the signature offline with asc verify; this page shows what the file states and checks no signature.")));

  if (!a) {
    page.appendChild(el("section", { class: "ev-card ev-card-empty" },
      lbl("No attestation loaded"),
      el("h2", { class: "ev-empty-title" }, "Unsigned"),
      el("p", { class: "h-sub" }, "To make a signed attestation that an assessor can verify offline, run:"),
      el("div", { class: "code" }, "asc attest ./repo --secret k.sec --public k.pub --framework nist-800-53"),
      el("p", { class: "h-sub" }, "It writes attestation.json, attestation.json.sig and attestation.cbom.json."),
      el("button", { class: "btn btn-outline", onClick: act.pickFiles }, "Load attestation.json")));
    if (m.coverage) page.appendChild(scopeTable(m, null));
    page.appendChild(fileFields(m));
    return page;
  }

  const subj = a.subject || {}, sum = a.summary || {}, signer = a.signer || {};
  const ready = a.quantum_ready === true, vulnFindings = sum.quantum_vulnerable || 0;
  const grid = el("div", { class: "ev-grid" });

  grid.appendChild(el("section", { class: "ev-card", "aria-labelledby": "ev-subject" },
    sourceTag("attestation"),
    el("div", { class: "ev-head" },
      el("div", null,
        lbl("Post-quantum readiness attestation"),
        el("h2", { class: "ev-subject", id: "ev-subject" }, subj.path || "subject"),
        el("div", { class: "m muted ev-meta" }, (typeof subj.files_scanned === "number" ? plural(subj.files_scanned, "file", "files") : "file count not stated") + " · rule pack " + ((a.pack && a.pack.id) || "not stated"))),
      el("div", { class: "seal", "aria-hidden": "true" },
        el("div", { class: "m seal-alg" }, signer.algorithm || "no signer stated"))),
    el("div", { class: "rule" }),
    el("div", { class: "stack" },
      el("div", null, lbl("Determination, as the file states it"),
        ready
          ? el("div", { class: "determination t-safe" }, "Quantum-ready ✓")
          : el("div", { class: "determination t-shor-text" }, "Not quantum-ready",
              vulnFindings > 0 ? el("button", { class: "link determination-link", onClick: function () { act.go({ view: "exposure", risk: "shor", item: null }); } }, plural(vulnFindings, "Shor-breakable finding", "Shor-breakable findings")) : " (see the scope)")),
      el("div", null, lbl("Scanned-tree digest (SHA-256)"),
        el("div", { class: "code" }, subj.content_digest || "not stated")),
      el("div", { class: "pair" },
        el("div", null, lbl("Signer key, as stated"), el("div", { class: "m small t-muted" }, signer.key_id || "not stated")),
        el("div", null, lbl("Digest truncated"), el("div", { class: "m small t-" + (subj.digest_truncated ? "grover" : "safe") }, subj.digest_truncated ? "yes" : "no")))),
    el("div", { class: "actions" },
      el("button", { class: "btn btn-solid", "data-open": "integrity-evidence", onClick: act.openIntegrity }, "Integrity check"),
      el("button", { class: "btn btn-outline", onClick: act.exportPack }, "Export evidence"))));

  const right = el("div", { class: "stack" });
  right.appendChild(moduleCard(a));
  right.appendChild(shareCard(m));
  if (a.controls_note) right.appendChild(el("p", { class: "muted note" }, String(a.controls_note)));
  (a.controls || []).forEach(function (ctl) {
    right.appendChild(el("section", { class: "fw" },
      el("div", { class: "fw-head" },
        el("div", null, el("h3", { class: "fw-name" }, ctl.framework),
          el("div", { class: "m fw-sub" }, (ctl.revision ? ctl.revision + " · " : "") + ctl.control)),
        el("div", { class: "badge t-accent" }, "Mapped")),
      ctl.title && ctl.title !== ctl.statement ? el("p", { class: "fw-text" }, ctl.title) : null,
      el("p", { class: "h-sub fw-text" }, ctl.statement),
      ctl.source ? el("p", { class: "m fw-sub" }, "Source: " + ctl.source) : null));
  });
  grid.appendChild(right);
  page.appendChild(grid);
  page.appendChild(scopeTable(m, a));
  page.appendChild(fileFields(m));
  return page;
}

// Every other value of the loaded files, as each file states it. A view of its own shows the skipped
// keys (findings, controls, the scope, the plan). New fields of the tool show here with no new code.
const SHOWN_ELSEWHERE = {
  attestation: ["findings", "controls", "coverage", "tool", "type", "schema_version"],
  results: ["findings", "coverage", "tool", "clean"],
  migration: ["primitives", "sections", "samples", "dependencies", "tls_settings", "tool", "type"],
};
function fileFields(m) {
  const box = el("section", { class: "table scope", "aria-labelledby": "fields-title" },
    el("div", { class: "scope-head" },
      el("h2", { class: "scope-title", id: "fields-title" }, "Fields of the loaded files"),
      el("div", { class: "scope-note" }, "Each value as the file states it. The views above show the findings, the controls, the scope and the plan.")));
  const files = [["attestation", m.attestation, "attestation.json"], ["results", m.result, "results.json"], ["migration", m.migration, "migration.json"]];
  files.forEach(function (f) {
    if (!f[1]) return;
    const body = el("div", { class: "scope-body" }, sourceTag(f[0]), el("h3", { class: "fw-name" }, f[2]));
    flatFields(f[1], SHOWN_ELSEWHERE[f[0]]).forEach(function (row) { body.appendChild(kvRow(row[0], row[1])); });
    box.appendChild(body);
  });
  return box;
}

function shareCard(m) {
  const total = m.counts.shor + m.counts.grover + m.counts.safe;
  return el("section", { class: "fw" },
    el("div", { class: "fw-head" },
      el("div", null, el("h3", { class: "fw-name" }, "Post-quantum transition"),
        el("div", { class: "fw-sub" }, "PQ-safe share of the algorithms. Dependencies are not counted"))),
    el("div", { class: "fw-meter" },
      el("div", { class: "bar6" }, el("div", { class: "bar6-fill seg-safe", vars: { "--w": m.transitionPct + "%" } })),
      el("div", { class: "m muted small" }, m.counts.safe + " of " + plural(total, "algorithm", "algorithms"))));
}

// The disclosed scope: what the scan covered and what it did not. From the attestation, else from
// the scan result. Each row is a field of the loaded file.
function scopeTable(m, a) {
  const cov = m.coverage || {}, blockers = coverageBlockers(m.coverage), limits = coverageLimits(m.coverage);
  const body = el("div", { class: "scope-body" },
    kvRow("Excluded directories", (cov.excluded_dirs || []).join("  ") || "none"),
    kvRow("Maximum depth", String(cov.max_depth != null ? cov.max_depth : "not stated")),
    kvRow("Archives not examined", String(cov.archives_unexamined != null ? cov.archives_unexamined : "not stated") + (cov.archives_unexamined ? " (the contents of .whl, .jar and .tar files are not extracted)" : "")),
    kvRow("Scans run", (cov.scans || []).join(", ") || "not stated"),
    kvRow("Not covered", (cov.excluded_classes || []).join(", ") || "not stated"));
  blockers.forEach(function (b) { body.appendChild(kvRow("Not certified: " + b.label, String(b.count) + (b.sample.length ? " (" + b.sample.slice(0, 5).join(", ") + ")" : ""))); });
  // the other fields of the coverage block, as the file states them
  flatFields(cov, ["excluded_dirs", "max_depth", "archives_unexamined", "scans", "excluded_classes"]).forEach(function (row) { body.appendChild(kvRow(row[0], row[1])); });
  limits.forEach(function (l) { body.appendChild(kvRow(l.label, l.value)); });
  if (a) {
    body.appendChild(kvRow("Rule pack SHA-256", String((a.pack || {}).sha256 || "not stated")));
    body.appendChild(kvRow("CBOM SHA-256", String((a.cbom || {}).sha256 || "not stated")));
    body.appendChild(kvRow("Readiness criterion", a.readiness_criterion || "not stated"));
  }
  const ri = (a && a.risk_inputs) || (m.result && m.result.risk_inputs);
  body.appendChild(kvRow("Exposure score inputs", ri ? ("scan year " + ri.scan_year + " + data lifetime " + ri.data_lifetime_years + " y + migration " + ri.migration_years + " y − horizon (" + ((ri.horizon || {}).key_establishment) + " key establishment, " + ((ri.horizon || {}).signature) + " signatures), from " + ri.inputs_from + ". The score sorts; it does not gate.") : "not stated"));
  return el("section", { class: "table scope", "aria-labelledby": "scope-title" },
    el("div", { class: "scope-head" },
      el("h2", { class: "scope-title", id: "scope-title" }, "Disclosed scope of the determination"),
      el("div", { class: "scope-note" }, "A result is only as good as what the scan covered."),
      sourceTag(m.coverageSource || "results")),
    body);
}
