// The integrity check dialog: four checks that the page can do offline, and the one it does not do.
// It does not check the ML-DSA signature: `asc verify` does that.
import { el } from "./dom.js";
import { moduleStatement } from "./integrity.js";

function line(tone, mark, title, detail) {
  return el("li", { class: "step" },
    el("span", { class: "step-glyph t-" + tone, "aria-hidden": "true" }, mark),
    el("div", null, el("div", { class: "step-text" }, title), detail ? el("div", { class: "m step-value" }, detail) : null));
}

export function render(S, act) {
  if (!S.verify) return null;
  const a = S.model.attestation, v = S.verify, signer = a.signer || {};
  const list = el("ol", { class: "steps" });
  if (!v.done) {
    list.appendChild(line("dim", "…", "Checking", null));
  } else {
    // 1. the attestation file
    if (v.file === "hashed") list.appendChild(line("accent", "#", "SHA-256 of attestation.json, as read", v.hash + "  (compare: sha256sum attestation.json)"));
    else if (v.file === "unavailable") list.appendChild(line("grover", "!", "Hash not available in this context", "The browser gives no crypto API here (plain http to another host). No result."));
    else list.appendChild(line("dim", "–", "No file to hash", "The bundled sample is not a file. Load attestation.json to hash it."));
    // 2. the CBOM
    const c = v.cbom;
    if (c.state === "match") list.appendChild(line("safe", "✓", "CBOM: its SHA-256 equals the hash that the attestation states", c.hash));
    else if (c.state === "mismatch") list.appendChild(line("shor-text", "✗", "CBOM: its SHA-256 differs from the hash that the attestation states", c.hash + " is not " + String((a.cbom || {}).sha256 || "stated")));
    else if (c.state === "unavailable") list.appendChild(line("grover", "!", "CBOM: hash not available in this context", null));
    else if (c.state === "not-stated") list.appendChild(line("grover", "!", "CBOM: The attestation records no CBOM hash", "Nothing to compare the loaded CBOM with. Its SHA-256: " + c.hash));
    else list.appendChild(line("dim", "–", "CBOM: not loaded", "Drop attestation.cbom.json to compare it with the hash in the attestation."));
    // 3. the counts of the attestation
    const k = v.consistency;
    list.appendChild(k.ok
      ? line("safe", "✓", "Counts: the summary equals the findings of the attestation", null)
      : line("shor-text", "✗", "Counts: the summary differs from the findings", k.mismatches.map(function (x) { return x.field + " states " + x.stated + ", findings " + x.found; }).join("; ")));
    // 4. the scan file against the attestation
    const x = v.cross;
    if (!x) list.appendChild(line("dim", "–", "Scan file: not compared", "Only one of results.json and attestation.json is loaded."));
    else if (x.ok && x.astInfo) list.appendChild(line("grover", "!", "Scan file: from a syntax-tree scan (pq-scan --ast); its findings can differ from the attestation",
      x.onlyInResults.length + " findings only in results.json, " + x.onlyInAttestation.length + " only in the attestation" + (x.pack === "same" ? ". The rule pack hash is the same." : ".")));
    else if (x.ok) list.appendChild(line("safe", "✓", "Scan file: the same findings as the attestation",
      [x.policyInfo ? x.policyInfo + " findings set aside by a policy ignore list, only in the attestation" : null, x.pack === "same" ? "The rule pack hash is the same." : null].filter(Boolean).join(". ") || null));
    else list.appendChild(line("shor-text", "✗", "The scan file and the attestation do not describe the same scan",
      [x.onlyInResults.length ? x.onlyInResults.length + " findings only in results.json" : null,
       x.onlyInAttestation.length ? x.onlyInAttestation.length + " only in the attestation" : null,
       x.pack === "differs" ? "different rule pack" : null].filter(Boolean).join("; ")));
    // 5. the signing module, as the file states it
    const mod = moduleStatement(a);
    list.appendChild(line({ release: "safe", development: "grover", unknown: "shor-text", none: "grover" }[mod.state],
      mod.state === "release" ? "✓" : "!", "Signing module, as stated by the file: " + mod.summary,
      "The signer's own statement, inside the signed bytes. Only asc verify checks the signature that covers it."));
    // 6. the signature: not here
    list.appendChild(line("accent", "→", "ML-DSA-65 signature: not checked here",
      "Run asc verify attestation.json --key <public key>"));
  }
  return el("div", { class: "modal-bg", onClick: act.closeVerify },
    el("div", { class: "modal", role: "dialog", "aria-modal": "true", "aria-labelledby": "integrity-title", onClick: function (e) { e.stopPropagation(); } },
      el("div", { class: "modal-head" },
        el("div", { class: "mark mark-small", "aria-hidden": "true" }, el("i"), el("s")),
        el("div", { class: "grow" }, el("h2", { class: "modal-title", id: "integrity-title" }, "Integrity check, offline"),
          el("div", { class: "modal-sub" }, "No network. The tool is the trust root.")),
        el("button", { class: "x", "aria-label": "Close", onClick: act.closeVerify }, "✕")),
      list,
      el("p", { class: "verdict-text" }, "This panel compares SHA-256 hashes and the internal consistency of the loaded files. It does not check the ML-DSA signature. Run ",
        el("code", { class: "t-accent" }, "asc verify attestation.json --key <public key>"), " to check the signature. Signer field: " + (signer.algorithm || signer.key_id ? (signer.algorithm || "algorithm not stated") + ", key " + (signer.key_id || "not stated") : "not stated") + ".")));
}
