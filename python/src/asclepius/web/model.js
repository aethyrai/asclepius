// Scan result and attestation to a view model. Pure: no DOM, no window. Every value comes from a
// field of a loaded file; nothing here invents a metric.
import { findingStatus, profileEvents } from "./profile.js";

// CWE tags asclepius assigns per category (see report.py _CWE).
export const CWE = {
  "quantum-vulnerable": ["CWE-327"],
  "quantum-weakened": ["CWE-326", "CWE-328"],
  "quantum-safe": [],
  "quantum-dependency": ["CWE-1357"],
};
// The text of `detail` before the first " — " that is outside a bracket, with each bracketed part
// removed (nested ones too). A bracket with no close takes the rest; a close with no open is text.
// An exact port of report._outside_brackets: one table of pairs tests the two.
function outsideBrackets(detail) {
  var out = [], depth = 0;
  for (var i = 0; i < detail.length; i++) {
    var ch = detail[i];
    if (ch === "(") {
      if (depth === 0) while (out.length && /\s/.test(out[out.length - 1])) out.pop();   // the space before a bracket goes with it
      depth++;
    } else if (ch === ")" && depth) {
      depth--;
    } else if (depth === 0) {
      if (detail.startsWith(" — ", i)) break;
      out.push(ch);
    }
  }
  return out.join("");
}

// The name of the primitive, as report._algo_name names it in the CBOM.
export function algoName(detail) {
  var d = String(detail);
  var m = /^(SSH|TLS): (.*) in /.exec(d);
  if (m && d.indexOf(" in ") >= 0) return d.slice(m[1].length + 2, d.lastIndexOf(" in ")) + " (" + m[1] + " setting)";
  var name = outsideBrackets(d).trim();
  var prefixes = ["X.509 certificate ", "private key "];
  for (var j = 0; j < prefixes.length; j++) if (name.startsWith(prefixes[j])) name = name.slice(prefixes[j].length);
  return name.trim();
}
export function familyOf(name) {
  var n = name.toUpperCase();
  if (/^RSA/.test(n)) return "RSA";
  if (/ELLIPTIC|ECDSA|ECDH|\bEC\b|CURVE|X25519|ED25519/.test(n)) return "ECC";
  if (/ML-KEM|KYBER/.test(n)) return "ML-KEM";
  if (/ML-DSA|DILITHIUM/.test(n)) return "ML-DSA";
  if (/SLH-DSA|SPHINCS|FN-DSA|FALCON/.test(n)) return "SLH-DSA";
  if (/SHA-?1|SHA-?256|SHA-?2|MD5|HASH/.test(n)) return "Hash";
  if (/DES|3DES|RC4|AES|SYMMETRIC|CHACHA|BLOWFISH/.test(n)) return "Symmetric";
  return name.split(/[\s/]/)[0];
}
// The kind of work that removes a finding (engine.fix_type; report.FIX_TYPE_LABELS has the same words).
export const FIX_LABEL = { config: "change a setting", reissue: "re-issue a certificate or key", code: "change code", upgrade: "upgrade a library" };
export const RISK = {
  "quantum-vulnerable": { key: "shor", label: "Shor-breakable" },
  "quantum-weakened": { key: "grover", label: "Grover-weakened" },
  "quantum-safe": { key: "safe", label: "Post-quantum" },
  "quantum-dependency": { key: "dep", label: "Dependency" },
};
var KEM = "ML-KEM (FIPS 203)", DSA = "ML-DSA (FIPS 204)";
// The target follows the use that the scan reported (the role of each finding's exposure score):
// a signature moves to ML-DSA, key establishment to ML-KEM. A mixed or unknown use names both.
export function targetFor(family, category, roles, name) {
  if (category === "quantum-safe") return "— already post-quantum";
  if (category === "quantum-weakened") {
    if (/HMAC|UMAC/i.test(name || "")) return "HMAC-SHA-256 or stronger";
    var m = { Symmetric: "AES-256-GCM", Hash: "SHA-384" };
    if (m[family]) return m[family];
    if (/\b(TLS|SSL)v?\d|TLS version|DTLSv/i.test(name || "")) return "TLS 1.3 (TLS 1.2 at the least)";
    return "see the recommendation";
  }
  var r = roles || {};
  if (r.signature && !r["key-establishment"] && !r.unknown) return DSA;
  if (r["key-establishment"] && !r.signature && !r.unknown) return KEM;
  return KEM + " for key exchange, " + DSA + " for signatures";
}
// The scanned folder: the path that the attestation states, else the folder that holds every finding.
export function scanRoots(findings, attestation) {
  var stated = attestation && attestation.subject && attestation.subject.path;
  if (typeof stated === "string" && stated) return [stated];
  var dirs = findings.map(function (f) { return String(f.location || "").split(":")[0].split("/").slice(0, -1); });
  if (!dirs.length || dirs.some(function (d) { return d[0] !== ""; })) return [];   // relative or none: nothing to cut
  var common = dirs[0];
  dirs.forEach(function (d) {
    var n = 0;
    while (n < common.length && n < d.length && common[n] === d[n]) n++;
    common = common.slice(0, n);
  });
  return common.length > 1 ? [common.join("/")] : [];
}
// A location relative to the scanned folder that contains it, so the table shows `java/Sign.java:1`
// and not the long prefix of the scan root. A location outside every target stays as it is.
export function relLocation(location, targets) {
  var loc = String(location);
  for (var i = 0; i < (targets || []).length; i++) {
    var root = String(targets[i]).replace(/\/+$/, "");
    if (root && loc.indexOf(root + "/") === 0) return loc.slice(root.length + 1);
  }
  return loc;
}
// The state of a finding in the status file (`status` of a finding): open, accepted, in progress, done.
export const STATE_LABEL = { open: "open", accepted: "accepted", "in-progress": "in progress", done: "marked done, still found" };
function statusOfFinding(s) {
  if (!s || typeof s !== "object" || !STATE_LABEL[s.state]) return null;
  return { state: s.state, owner: typeof s.owner === "string" ? s.owner : "", note: typeof s.note === "string" ? s.note : "" };
}
// "change code (2), change a setting (1)": the fix types of a count map, in the order of FIX_LABEL.
export function fixTypeText(counts) {
  var c = counts && typeof counts === "object" ? counts : {};
  return Object.keys(FIX_LABEL).filter(function (k) { return typeof c[k] === "number" && c[k] > 0; })
    .map(function (k) { return FIX_LABEL[k] + " (" + c[k] + ")"; }).join(", ");
}
export function moduleOf(location) {
  // The containing directory is the meaningful "module". Works for both relative sample paths
  // (tls-ingress/terminator.py -> tls-ingress) and the absolute paths a real scan emits
  // (/tmp/estate/device-identity/attest.go -> device-identity).
  var path = String(location).split(":")[0];
  var seg = path.split("/").filter(Boolean);
  if (seg.length >= 2) return seg[seg.length - 2];
  return seg[0] || path;
}

// ---- migration relevance (mirrors engine.finding_relevance) ----
// Live crypto in source/cert is actionable; the same term in a doc/test/lockfile/log is a mention.
var _SRC = /\.(py|pyi|js|mjs|cjs|ts|tsx|jsx|go|rs|java|c|h|cc|cpp|hpp|cxx|rb|php|swift|cs|kt|kts|scala|sh|bash|zsh|sol|vue|svelte|m|mm|dart|ex|exs|erl|clj|adb|ads|pl|pm|lua|r|jl|hs|ml|fs|groovy|gradle)$/;
var _CERT = /\.(pem|crt|cer|der|csr|key|p12|pfx|pkcs12|jks|keystore|bks|pub|asc|gpg|pgp|p7s|p7m|p7b|p7c)$/;
var _DOC = /\.(md|markdown|rst|txt|adoc|puml|html|htm|tex)$/;
var _CFG = /\.(json|yaml|yml|toml|ini|cfg|conf|xml|lock|properties|env)$/;
var _LOCK = /(^|\/)(cargo\.lock|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|poetry\.lock|go\.sum|gemfile\.lock|composer\.lock)$/;
var _INFRA = /\.(tf|tfvars|tfstate|hcl|bicep|pp|sls|nomad|jsonnet|libsonnet)$/;
var _INFRANAME = /^(dockerfile|containerfile|docker-compose\.ya?ml|compose\.ya?ml|kustomization\.ya?ml|chart\.yaml|values\.yaml)$|^(dockerfile|containerfile)\./;
var _INFRASEG = /(^|\/)(k8s|kubernetes|helm|charts|manifests|deploy|deployment|deployments|ansible|playbooks|roles|terraform|cloudformation|cfn|infra|infrastructure|kustomize|overlays|argocd|flux|pulumi)\//;
var _DOCSEG = /(^|\/)(docs|doc|documentation|examples|example|samples|sample)\//;
var _TESTSEG = /(^|\/)(test|tests|__tests__|fixtures|testdata|e2e|bench|benches|benchmark|benchmarks|test-vectors|test_vectors|testvectors)(\/|$)/;
export const ACTIONABLE = { source: 1, cert: 1, settings: 1, infra: 1 };  // settings = a parsed SSH/TLS directive

export function classifyPath(location) {
  var p = String(location).split(":")[0].toLowerCase();
  var base = p.split("/").pop();
  if (_LOCK.test(p) || /\.lock$/.test(base)) return "config";
  if (_TESTSEG.test(p) || /^test[_-]/.test(base) || /_test\.|\.test\.|\.spec\./.test(base)) return "test";
  if (_CERT.test(base)) return "cert";
  if (_SRC.test(base)) return "source";
  var inDocs = _DOCSEG.test(p);
  if (_INFRA.test(base) || _INFRANAME.test(base)) return inDocs ? "doc" : "infra";
  if (_DOC.test(base)) return "doc";
  if (_CFG.test(base)) return !inDocs && _INFRASEG.test(p) ? "infra" : "config";
  return "data";
}
export function relevanceOf(f) {
  if (f.relevance) return f.relevance;
  var rel = classifyPath(f.location || "");
  if (rel === "test" || !/^(SSH|TLS): /.test(f.detail || "")) return rel;
  return _DOCSEG.test(String(f.location || "").split(":")[0].toLowerCase()) ? "doc" : "settings";
}

export function normalize(result, attestation, migration) {
  // a file is untrusted input: findings that are not a list, or items that are not objects, are skipped
  var findings = (result && Array.isArray(result.findings) ? result.findings : []).filter(function (f) {
    return f !== null && typeof f === "object" && typeof f.category === "string";
  });
  var groups = {}; // key -> asset
  var targets = scanRoots(findings, attestation);
  findings.forEach(function (f) {
    var cat = f.category;
    var isDep = cat === "quantum-dependency";
    var name = isDep ? String(f.detail).split(" (")[0].trim() : algoName(f.detail);
    var key = cat + "::" + name;
    if (!groups[key]) {
      var fam = isDep ? "Dependency" : familyOf(name);
      groups[key] = {
        id: key.replace(/[^a-z0-9]+/gi, "-").toLowerCase(),
        name: name, family: fam, category: cat, risk: RISK[cat] || RISK["quantum-weakened"],
        target: "", roles: {}, ecosystem: f.ecosystem || "", fixTypes: {},
        sampleDetail: f.detail, confidence: "high", occurrences: [], modules: {},
        exposureYears: null, exposureRole: "unknown",
      };
    }
    var g = groups[key];
    // exposure score (asc computes it: scan year + data lifetime + migration time - horizon)
    if (f.exposure && typeof f.exposure.exposure_years === "number" &&
        (g.exposureYears === null || f.exposure.exposure_years > g.exposureYears)) {
      g.exposureYears = f.exposure.exposure_years; g.exposureRole = String(f.exposure.role || "unknown");
    }
    var mod = moduleOf(f.location);
    var rel = relevanceOf(f);
    g.roles[f.exposure && f.exposure.role ? String(f.exposure.role) : "unknown"] = true;
    g.occurrences.push({
      location: f.location, display: relLocation(f.location, targets), module: mod, confidence: f.confidence || "high", relevance: rel,
      severity: f.severity || null, ecosystem: f.ecosystem || null, packId: f.pack_id || null,
      baselineStatus: f.baseline_status || null, target: f.target || null,
      exposureYears: f.exposure && typeof f.exposure.exposure_years === "number" ? f.exposure.exposure_years : null,
      exposureRole: f.exposure ? String(f.exposure.role || "") : null,
      fixType: FIX_LABEL[f.fix_type] ? f.fix_type : null,
      certificate: f.certificate && typeof f.certificate === "object" ? f.certificate : null,
      profileStatus: findingStatus(f),
      fingerprint: typeof f.fingerprint === "string" ? f.fingerprint : null,
      transitive: f.transitive === true,
      status: statusOfFinding(f.status),
    });
    if (FIX_LABEL[f.fix_type]) g.fixTypes[f.fix_type] = (g.fixTypes[f.fix_type] || 0) + 1;
    g.modules[mod] = true;
    if (f.confidence === "low") g.confidence = "low";
  });

  var assets = Object.keys(groups).map(function (k) {
    var g = groups[k];
    g.count = g.occurrences.length;
    g.target = targetFor(g.family, g.category, g.roles, g.name);
    g.acount = g.occurrences.filter(function (o) { return ACTIONABLE[o.relevance]; }).length;
    // actionable (source/cert) occurrences first so the table shows a live file:line by default
    g.occurrences.sort(function (a, b) { return (ACTIONABLE[a.relevance] ? 0 : 1) - (ACTIONABLE[b.relevance] ? 0 : 1); });
    g.moduleList = Object.keys(g.modules).sort();
    return g;
  });

  var modSet = {};
  assets.forEach(function (a) { a.moduleList.forEach(function (m) { modSet[m] = true; }); });

  var by = function (key) { return assets.filter(function (a) { return a.risk.key === key; }); };
  var vuln = by("shor"), weak = by("grover"), safe = by("safe"), dep = by("dep");
  var migBase = vuln.length + weak.length + safe.length;
  var transitionPct = migBase ? Math.round((safe.length / migBase) * 100) : 0;
  var actionable = assets.reduce(function (n, a) { return n + a.acount; }, 0);
  var cov = coverageOf(result, attestation);

  return {
    assets: assets,
    vuln: vuln, weak: weak, safe: safe, dep: dep,
    modules: ["ALL"].concat(Object.keys(modSet).sort()),
    counts: {
      shor: vuln.length, grover: weak.length, safe: safe.length, dep: dep.length,
      findings: findings.length,
    },
    findingsTotal: findings.length,
    findingsActionable: actionable,
    transitionPct: transitionPct,
    meta: {
      tool: (result && result.tool) || "asclepius",
      version: (result && result.version) || "",
      pack: (result && result.pack) || "",
      targets: (result && result.targets_scanned) || [],
      roots: targets,
      clean: result ? !!result.clean : true,
      indicators: result ? result.indicators_found : 0,
    },
    attestation: attestation || null,
    result: result || null,
    // the report-only profile block: the attestation's (signed) wins over the scan result's
    profile: (attestation && attestation.profile) || (result && result.profile) || null,
    tracking: result && result.tracking && typeof result.tracking === "object" ? result.tracking : null,
    migration: migration || null,
    cross: null,
    coverage: cov.block, coverageSource: cov.source, scopeStated: cov.block !== null,
  };
}

// Exposure order: most exposed first; an asset with no score (weakened) after the scored ones.
const ROLE_RANK = { "key-establishment": 0, "unknown": 1, "signature": 2 };
export function exposureOrder(assets) {
  return assets.slice().sort(function (a, b) {
    if ((a.exposureYears === null) !== (b.exposureYears === null)) return a.exposureYears === null ? 1 : -1;
    if (a.exposureYears !== b.exposureYears) return (b.exposureYears || 0) - (a.exposureYears || 0);
    var r = (ROLE_RANK[a.exposureRole] || 0) - (ROLE_RANK[b.exposureRole] || 0);
    if (r) return r;
    var la = firstLocation(a), lb = firstLocation(b);
    return la < lb ? -1 : la > lb ? 1 : 0;
  });
}
function firstLocation(a) { return (a.occurrences && a.occurrences[0] && String(a.occurrences[0].location)) || ""; }

// ---- what the scan covered, and what blocks a readiness claim ----
// The coverage block of the signed attestation wins; else the block of the scan result. A result of an
// earlier version has `scope` instead: its scope is not stated, and the page shows no typed-in list.
export function coverageOf(result, attestation) {
  if (attestation && attestation.coverage && typeof attestation.coverage === "object") return { block: attestation.coverage, source: "attestation" };
  if (result && result.coverage && typeof result.coverage === "object") return { block: result.coverage, source: "results" };
  return { block: null, source: null };
}

function num(v) { return typeof v === "number" && isFinite(v) ? v : 0; }
function sample(v) { return v && Array.isArray(v.sample) ? v.sample.map(String) : []; }

// The parts of a scan that the tool cannot certify. The same rule as the tool: a readiness claim needs
// none of them (configscan.blocks_readiness, unreadable paths, pq-allow lines).
export function coverageBlockers(c) {
  if (!c || typeof c !== "object") return [];
  var s = c.settings || {}, out = [];
  var add = function (key, label, count, lines) { if (count > 0) out.push({ key: key, label: label, count: count, sample: lines || [] }); };
  add("suppressed", "Lines set aside with pq-allow", num(c.suppressed_lines && c.suppressed_lines.count), sample(c.suppressed_lines));
  add("unclassified", "Algorithm names in settings that the rules do not classify", num(c.unclassified_config_algorithms && c.unclassified_config_algorithms.count), sample(c.unclassified_config_algorithms));
  add("templated", "Settings values that are templates, not values", num(c.templated_settings && c.templated_settings.count), sample(c.templated_settings));
  add("unreadable", "Paths that the scan could not read", num(c.unreadable_paths), Array.isArray(c.unreadable_sample) ? c.unreadable_sample.map(String) : []);
  add("long-lines", "Settings lines skipped because they are too long", num(s.skipped_long_lines));
  add("unreadable-settings", "Settings files that the scan could not read", num(s.unreadable_files));
  add("truncated", "Settings scan stopped at its limit", s.truncated === true ? 1 : 0);
  return out;
}

// Disclosed limits: not blockers, but a reader must know them.
export function coverageLimits(c) {
  if (!c || typeof c !== "object") return [];
  var out = [];
  if (num(c.archives_unexamined) > 0) out.push({ key: "archives", label: "Archives whose contents were not examined", value: String(c.archives_unexamined) });
  if (c.certificate_parser === "not installed") out.push({ key: "certs", label: "Certificate parser", value: "not installed: certificate and key files are read by pattern only" });
  return out;
}

// The word of the page. Only the attestation can say "ready". A blocker is "not certified", never clean.
export function statusOf(m) {
  var st = statusWord(m);
  st.reasons = st.word === "not-ready" ? reasonsOf(m) : [];
  return st;
}
// Why the page says "not quantum-ready": the Shor-breakable findings, as the source of the word states them.
function reasonsOf(m) {
  var a = m.attestation;
  if (a) {
    var n = num(a.summary && a.summary.quantum_vulnerable);
    return [{ key: "shor", label: "Shor-breakable findings, as the attestation states", count: n, findings: n }];
  }
  var findings = m.vuln.reduce(function (t, x) { return t + x.count; }, 0);
  return [{ key: "shor", label: "Shor-breakable primitives", count: m.counts.shor, findings: findings }];
}
function statusWord(m) {
  var blockers = coverageBlockers(m.coverage), a = m.attestation;
  if (a) {
    // the attestation only: results.json can be of another scan
    if (a.quantum_ready === true) return { word: "ready", source: "attestation", blockers: blockers };
    var stated = num(a.summary && a.summary.quantum_vulnerable) > 0 ||
      (Array.isArray(a.findings) && a.findings.some(function (f) { return f && f.category === "quantum-vulnerable"; }));
    return { word: stated ? "not-ready" : "not-certified", source: "attestation", blockers: blockers };
  }
  // a policy ignore list of the daily scan set findings aside: never a clean word over them
  var stated = m.result && m.result.gating ? m.result.gating.suppressed : 0;
  var setAside = Number.isInteger(stated) && stated > 0 ? stated : 0;   // a whole number, as the tool writes it
  if (setAside > 0) blockers = blockers.concat([{ key: "policy", label: "Findings set aside by the ignore list of a policy file", count: setAside, sample: [] }]);
  if (blockers.length) return { word: "not-certified", source: "results", blockers: blockers };
  if (m.counts.shor > 0) return { word: "not-ready", source: "results", blockers: blockers };
  if (!m.scopeStated) return { word: "scope-not-stated", source: "results", blockers: blockers };
  return { word: "no-finding", source: "results", blockers: blockers };
}

// Which kind of asclepius output a parsed JSON file is, by its content.
export function kindOf(obj) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null;
  if (obj.type === "pq-migration-plan") return "migration";
  if (obj.bomFormat === "CycloneDX") return "cbom";
  if (obj.type === "pq-readiness-attestation" || obj.signer || obj.subject) return "attestation";
  if (obj.findings) return "results";
  return null;
}

// Minimal reconstruction so loading only an attestation keeps the prior findings.
export function reconstructResult(model) {
  var fs = [];
  model.assets.forEach(function (a) {
    a.occurrences.forEach(function (o) {
      fs.push({ category: a.category, detail: a.sampleDetail, location: o.location, confidence: o.confidence });
    });
  });
  return { tool: model.meta.tool, version: model.meta.version, pack: model.meta.pack, targets_scanned: model.meta.targets, findings: fs, clean: model.meta.clean, indicators_found: model.meta.indicators };
}

// ---- the planning views: Certificates, Deadlines, Changes ----
function str(v) { return typeof v === "string" && v ? v : "not stated"; }
function year(v) { return typeof v === "string" && /^[0-9]{4}-/.test(v) ? parseInt(v.slice(0, 4), 10) : null; }
function horizons(m) {
  var ri = m.result && m.result.risk_inputs, h = ri && ri.horizon;
  if (!h || typeof h !== "object" || !Number.isInteger(h.key_establishment) || !Number.isInteger(h.signature)) return null;
  return { kex: h.key_establishment, sig: h.signature, now: Number.isInteger(ri.scan_year) ? ri.scan_year : null,
    source: typeof ri.horizon_source === "string" ? ri.horizon_source : "" };
}

// One row for each certificate (by fingerprint), from the `certificate` record of its findings. A
// classical certificate first, then the one that stays valid longest: it is trusted past the deadline.
export function certInventory(m) {
  var by = {}, out = [], h = horizons(m);
  m.assets.forEach(function (a) {
    a.occurrences.forEach(function (o) {
      var c = o.certificate;
      if (!c) return;
      var key = str(c.sha256) + "|" + (typeof c.sha256 === "string" ? "" : o.location);
      if (!by[key]) {
        var y = year(c.not_after);
        by[key] = {
          sha256: str(c.sha256), subject: str(c.subject), issuer: str(c.issuer), selfSigned: c.self_signed === true,
          key: str(c.key), signatureAlgorithm: str(c.signature_algorithm), notBefore: str(c.not_before),
          notAfter: str(c.not_after), serial: str(c.serial), expiresYear: y, category: a.category, risk: a.risk,
          classical: a.category !== "quantum-safe", assetId: a.id, locations: [],
          pastDeadline: !!(h && y !== null && a.category !== "quantum-safe" && y >= h.sig),
        };
        out.push(by[key]);
      }
      by[key].locations.push({ location: o.location, display: o.display });
    });
  });
  return out.sort(function (a, b) {
    if (a.classical !== b.classical) return a.classical ? -1 : 1;
    if (a.notAfter !== b.notAfter) return a.notAfter < b.notAfter ? 1 : -1;
    return a.subject < b.subject ? -1 : a.subject > b.subject ? 1 : 0;
  });
}

// The years that matter for the plan: the scan year, the two deadlines of the exposure score (a
// finding of unknown role has the key-establishment deadline, as in risk.py), and the expiry of each
// classical certificate. From `risk_inputs` only: no stated inputs, no year.
export function deadlineTimeline(m) {
  var h = horizons(m);
  if (!h) return { stated: false, events: [] };
  var n = { "key-establishment": 0, signature: 0, unknown: 0 };
  m.vuln.forEach(function (a) {
    a.occurrences.forEach(function (o) {
      if (!ACTIONABLE[o.relevance]) return;
      var role = o.exposureRole === "signature" || o.exposureRole === "key-establishment" ? o.exposureRole : "unknown";
      n[role]++;
    });
  });
  var events = [];
  if (h.now !== null) events.push({ year: h.now, kind: "now", order: 0 });
  events.push({ year: h.kex, kind: "deadline", role: "key-establishment", findings: n["key-establishment"] + n.unknown, unknown: n.unknown, order: 1 });
  events.push({ year: h.sig, kind: "deadline", role: "signature", findings: n.signature, unknown: 0, order: 1 });
  var byYear = {};
  certInventory(m).forEach(function (c) {
    if (!c.classical || c.expiresYear === null) return;
    if (!byYear[c.expiresYear]) {
      byYear[c.expiresYear] = { year: c.expiresYear, kind: "expiry", certs: [], afterSignatureDeadline: c.expiresYear >= h.sig, order: 2 };
      events.push(byYear[c.expiresYear]);
    }
    byYear[c.expiresYear].certs.push(c);
  });
  profileEvents(m.profile).forEach(function (e) { events.push(e); });   // a profile's own dates, when one is loaded
  events.sort(function (a, b) { return a.year - b.year || a.order - b.order; });
  return { stated: true, scanYear: h.now, source: h.source, events: events };
}

// New, unchanged and fixed against the baseline of the scan (`gating.baseline`), and each new finding.
export function baselineChanges(m) {
  var g = m.result && m.result.gating && m.result.gating.baseline;
  if (!g || typeof g !== "object") return { stated: false, items: [] };
  var count = function (v) { return Number.isInteger(v) && v >= 0 ? v : 0; };
  var items = [];
  m.assets.forEach(function (a) {
    a.occurrences.forEach(function (o) {
      if (o.baselineStatus === "new") items.push({ name: a.name, category: a.category, risk: a.risk, assetId: a.id, location: o.location, display: o.display });
    });
  });
  items.sort(function (a, b) { return a.location < b.location ? -1 : a.location > b.location ? 1 : 0; });
  return { stated: true, path: str(g.path), counts: { new: count(g.new), unchanged: count(g.unchanged), fixed: count(g.fixed) }, items: items };
}
// The signature deadline that `risk_inputs` states, or null.
export function signatureDeadline(m) { var h = horizons(m); return h ? h.sig : null; }
