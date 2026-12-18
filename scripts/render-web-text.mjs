// Render the text of each dashboard view, and of the detail panel of each primitive, from the
// bundled sample. Used to prove that a refactor changes no visible text: run it before and after,
// then compare. Test tooling: no network, no browser.
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import vm from "node:vm";
import { makeEnv, textLines, byClass } from "../python/tests/web/fake-dom.mjs";

// Usage: render-web-text.mjs <web dir> [--views a,b] [--results f] [--attestation f] [--migration f]
// The files given replace the bundled sample. An unknown option is an error, so a typo never renders
// the sample in silence.
import { mkdtempSync, cpSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
const args = process.argv.slice(2);
const opts = { views: null, results: null, attestation: null, migration: null };
let webArg = null;
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a.startsWith("--")) {
    const key = a.slice(2);
    if (!(key in opts) || i + 1 >= args.length) { console.error("render-web-text: unknown or incomplete option " + a); process.exit(2); }
    opts[key] = args[++i];
  } else if (webArg === null) webArg = a;
  else { console.error("render-web-text: unexpected argument " + a); process.exit(2); }
}
let web = resolve(webArg || ".");
if (opts.results || opts.attestation || opts.migration) {
  // a copy of the page with the given files as its sample: the page code stays the same
  const copy = mkdtempSync(join(tmpdir(), "render-web-"));
  cpSync(web, copy, { recursive: true });
  const read = (f) => (f ? JSON.parse(readFileSync(f, "utf8")) : null);
  const sample = { result: read(opts.results) || { findings: [] }, attestation: read(opts.attestation), migration: read(opts.migration) };
  writeFileSync(join(copy, "sample-data.js"), "export const ASC_SAMPLE = " + JSON.stringify(sample) + ";\n");
  web = copy;
}
const isModule = /<script[^>]*type="module"/.test(readFileSync(join(web, "index.html"), "utf8"));
let generation = 0;

async function load(hash) {
  const env = makeEnv(hash);
  const g = {
    document: env.document, window: env.window, location: env.location, history: env.history,
    setTimeout: () => 0, clearTimeout: () => {}, TextEncoder, URL, Blob: class {}, console,
    fetch: () => Promise.reject(new Error("offline")), FileReader: class {}, Promise, JSON, Math, Object, Array, String, Number, Date, RegExp, Uint8Array,
  };
  env.window.addEventListener = env.window.addEventListener.bind(env.window);
  if (isModule) {
    Object.assign(globalThis, g);
    await import(pathToFileURL(join(web, "app.js")).href + "?g=" + (++generation));
  } else {
    const ctx = vm.createContext({ ...g, addEventListener: env.window.addEventListener.bind(env.window) });
    ctx.window = ctx; ctx.window.ASC_SAMPLE = undefined;
    Object.assign(ctx, { location: env.location, history: env.history, document: env.document });
    for (const f of ["sample-data.js", "app.js"]) {
      // the legacy page is a classic script: a module sample is read as the global it used to set
      const code = readFileSync(join(web, f), "utf8").replace(/^export const ASC_SAMPLE = /m, "window.ASC_SAMPLE = ");
      vm.runInContext(code, ctx, { filename: f });
    }
  }
  return env;
}

const out = [];
const app = (env) => env.document.getElementById("app");
const VIEWS = opts.views ? opts.views.split(",")
  : ["overview", "exposure", "migration", "certificates", "deadlines", "changes", "evidence"];
for (const view of VIEWS) {
  const env = await load(view);
  const lines = textLines(app(env));
  if (view === "overview" && !isModule) continue;   // the classic page has no Overview view
  out.push(`=== ${view} ===`, ...lines);
}
// Detail panels: open each card of the Migration view in turn (it lists every primitive).
{
  const env = await load("migration");
  const n = byClass(app(env), "card").length;
  for (let i = 0; i < n; i++) {
    const card = byClass(app(env), "card")[i];
    card.click();
    const panel = byClass(app(env), "drawer")[0] || byClass(app(env), "panel")[0];
    const lines = panel ? textLines(panel) : [];
    out.push(`=== detail: ${lines[1] || i} ===`, ...lines);
    env.document.dispatch("keydown", { key: "Escape" });
  }
}
process.stdout.write(out.join("\n") + "\n");
