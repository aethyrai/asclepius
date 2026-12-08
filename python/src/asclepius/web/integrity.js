// Offline checks of the loaded files. Pure: the caller passes the bytes and the crypto object.
// None of this checks the ML-DSA-65 signature: `asc verify` does that.
import { SIGNER_BUILDS } from "./signer-builds.js";

// SHA-256 of the bytes as read. null when the page has no crypto.subtle (not a secure context).
export async function sha256Hex(bytes, subtle) {
  if (!subtle || typeof subtle.digest !== "function") return null;
  const b = new Uint8Array(await subtle.digest("SHA-256", bytes));
  let hex = "";
  for (const x of b) hex += x.toString(16).padStart(2, "0");
  return hex;
}

const CATEGORIES = [
  ["quantum_vulnerable", "quantum-vulnerable"],
  ["quantum_weakened", "quantum-weakened"],
  ["quantum_safe", "quantum-safe"],
];

// The counts that the summary states, against the findings of the same file, for each category.
export function consistency(attestation) {
  const sum = (attestation && attestation.summary) || {};
  const fs = Array.isArray(attestation && attestation.findings) ? attestation.findings : [];
  const mismatches = [];
  for (const [field, category] of CATEGORIES) {
    if (!(field in sum)) continue;
    const found = fs.filter((f) => f.category === category).length;
    if (sum[field] !== found) mismatches.push({ field, stated: sum[field], found });
  }
  return { ok: mismatches.length === 0, mismatches };
}

// The CBOM file against the hash that the attestation states for it.
export async function cbomCheck(bytes, attestation, subtle) {
  const stated = String(((attestation && attestation.cbom) || {}).sha256 || "").replace(/^sha256:/, "");
  if (!bytes) return { state: "absent", hash: null };
  const hex = await sha256Hex(bytes, subtle);
  if (hex === null) return { state: "unavailable", hash: null };
  if (!stated) return { state: "not-stated", hash: hex };   // nothing to compare with: not a change
  return { state: hex === stated ? "match" : "mismatch", hash: hex };
}

function keyOf(f) { return [f.category, f.detail, f.location].map(String).join(" "); }

// Do the scan result and the attestation describe the same scan? The set of (category, detail,
// location) of the findings, and the rule pack when both files state its hash. results.json has no
// tree digest, so equal counts are not enough. The verdict words may differ for one scan (the daily
// scan honours a pq-allow marker, the signed statement does not): that is not a difference.
export function crossCheck(result, attestation) {
  if (!result || !attestation) return null;
  const a = new Set((attestation.findings || []).map(keyOf));
  const r = new Set((result.findings || []).map(keyOf));
  const onlyInResults = [...r].filter((k) => !a.has(k)).sort();
  const onlyInAttestation = [...a].filter((k) => !r.has(k)).sort();
  const rp = result.pack_sha256, ap = attestation.pack && attestation.pack.sha256;
  const pack = rp && ap ? (rp === ap ? "same" : "differs") : "not stated";
  // the daily scan applies the ignore list of a policy file, the attestation does not. For one scan the
  // findings only in the attestation are exactly the ones the policy set aside: equality, never "at
  // most". results.json is not signed, so the count is information on every view, never silence.
  const stated = (result.gating || {}).suppressed;
  const setAside = Number.isInteger(stated) && stated > 0 ? stated : 0;   // the tool writes a whole number; anything else is not stated
  const policyInfo = !onlyInResults.length && onlyInAttestation.length > 0 && onlyInAttestation.length === setAside ? setAside : null;
  // `pq-scan --ast` reads *.py files by their syntax tree; `attest` never does. It changes the findings
  // of .py files of the same tree, and it does not empty a file. results.json is not signed, so one
  // field never makes the two files equal: a difference is information at best, never silence.
  const astScan = result.ast_scan === true;
  const astInfo = astScan && onlyInResults.length + onlyInAttestation.length > 0 && astExplains(result, attestation, onlyInResults, onlyInAttestation)
    ? onlyInResults.length + onlyInAttestation.length : null;
  const sameFindings = astInfo !== null || policyInfo !== null || (!onlyInAttestation.length && !onlyInResults.length);
  return { ok: sameFindings && pack !== "differs", onlyInResults, onlyInAttestation, pack, policyInfo: pack !== "differs" ? policyInfo : null, astScan, astInfo: pack !== "differs" ? astInfo : null };
}

// A path with "." and ".." resolved, so that a prefix test compares real directories.
function normPath(p) {
  const abs = p.startsWith("/"), out = [];
  for (const seg of p.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") { if (out.length && out[out.length - 1] !== "..") out.pop(); else if (!abs) out.push(".."); }
    else out.push(seg);
  }
  return (abs ? "/" : "") + out.join("/");
}
function fileOf(key) { const loc = key.slice(key.lastIndexOf(" ") + 1); return normPath(loc.replace(/:\d+$/, "")); }

// Can a syntax-tree scan of the attestation's own tree explain these differences? Each differing
// finding is in a .py file under the scanned path (whole segments, after "." and ".." are resolved),
// neither side is empty, and at least one differing file has findings on both sides (the syntax-tree
// scan replaces hits in a file; it does not move a scan to other files).
function astExplains(result, attestation, onlyInResults, onlyInAttestation) {
  const diff = onlyInResults.concat(onlyInAttestation);
  if (!(result.findings || []).length || !(attestation.findings || []).length) return false;
  const root = normPath(String(((attestation.subject || {}).path) || ""));
  for (const k of diff) {
    const file = fileOf(k);
    if (!/\.py$/.test(file)) return false;
    if (file.startsWith("/") && (!root.startsWith("/") || !file.startsWith(root === "/" ? "/" : root + "/"))) return false;
  }
  const filesOf = (fs) => new Set(fs.map((f) => normPath(String(f.location).replace(/:\d+$/, ""))));
  const inR = filesOf(result.findings), inA = filesOf(attestation.findings);
  return diff.some((k) => inR.has(fileOf(k)) && inA.has(fileOf(k)));
}

// The signing module that a statement names, as stated by the file. This checks no signature: it
// reads the block signer.module and compares it with the list of builds of THIS asclepius, by the
// rule of `asc verify` (signing.module_form). state: "release" | "development" | "unknown" | "none".
const MODULE_KEYS = ["name", "version", "build", "certificate", "fips140_enabled", "release", "program", "platform"];
function shown(v) { return String(v === null ? "null" : v).replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, 200); }

export function moduleStatement(attestation, builds = SIGNER_BUILDS) {
  const signer = attestation && typeof attestation === "object" ? attestation.signer : null;
  if (!signer || typeof signer !== "object" || !("module" in signer)) {
    return { state: "none", summary: "this statement names no signing module", fields: [] };
  }
  const m = signer.module;
  const isObj = m !== null && typeof m === "object" && !Array.isArray(m);
  const fields = isObj ? MODULE_KEYS.map((k) => [k, shown(m[k])]) : [];
  const certificates = new Map((builds.accepted || []).map((e) => [e.build, e.certificate]));
  const exact = isObj && Object.keys(m).length === MODULE_KEYS.length && MODULE_KEYS.every((k) => k in m)
    && m.name === builds.module && m.version === builds.module_version && m.fips140_enabled === true
    && (builds.platforms || []).includes(m.platform) && typeof m.program === "string"
    && /^asclepius-signer \d{1,4}\.\d{1,4}\.\d{1,4}$/.test(m.program) && typeof m.build === "string" && certificates.has(m.build);
  if (exact && m.release === true && m.certificate === certificates.get(m.build)) {
    return { state: "release", summary: m.name + " " + m.version + ", build " + m.build + ", certificate " + m.certificate, fields };
  }
  if (exact && m.release === false && m.certificate === null) {
    return { state: "development", summary: m.name + " " + m.version + ", build " + m.build + ": a development build of the signer, with no certificate", fields };
  }
  return { state: "unknown", summary: "unknown: this asclepius does not accept the module that the file names" + (isObj ? " (build " + shown(m.build) + ")" : ""), fields };
}
