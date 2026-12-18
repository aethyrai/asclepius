# asclepius dashboard (offline web UI)

A self-contained web dashboard for post-quantum readiness scans: HTML, CSS and JavaScript modules,
**no framework, no build step, no CDN, no telemetry**. The page makes no network request.

## Plain English

Run one command and a dashboard opens in your browser. It has four views:

1. **Overview** — the determination as the loaded attestation states it, with the words "this page
   does not check the signature", the counts that open the list behind them, and what the scan did
   not cover. A part of the scan that blocks a readiness claim (for example a line set aside with
   `pq-allow`) shows as "Not certified", never as clean.
2. **Exposure** — the at-risk primitives, most exposed first (the exposure score), with the exact
   `file:line` where each occurs.
3. **Migration** — the inventory by transition state (Shor-breakable, Grover-weakened, post-quantum,
   dependencies), with the post-quantum target for each, filtered by module.
4. **Certificates** — one card for each certificate that the scan parsed (its `certificate` record):
   subject, issuer, key, signature algorithm, validity, serial and fingerprint. A classical
   certificate that stays valid after the signature deadline is marked.
5. **Deadlines** — by year: the scan year, the key-establishment and signature deadlines of the
   exposure score with the findings for each, and the expiry of each classical certificate.
6. **Changes** — new, unchanged and fixed findings against a baseline file
   (`asc dashboard . --baseline asclepius-baseline.json`), with each new finding, and the states of
   the status file (`asc dashboard . --status asclepius-status.yml`). The detail panel shows the
   state, owner, note and fingerprint of each location.
7. **Evidence** — the attestation as the file states it, the signing module that it names, the
   integrity check, and the disclosed scope: which directories were skipped, how deep the scan
   looked, and what it does not cover. The module block is the signer's own statement. The page
   compares it with the list of builds that this asclepius accepts (`signer-builds.js`, generated
   from `data/signer-builds.json`), and shows "unknown" for another build. It checks no signature.

Each block says where its data comes from: the signed attestation, or `results.json`, which is not
signed. The address holds the view, the filters and the open item, so Back works and a link opens
the same view.

Everything stays on the machine.

## Run it

```bash
asclepius dashboard .                 # scan ./, open the dashboard (loopback only)
asclepius keygen --secret-out key.sec --public-out key.pub   # once: the signing keys
asclepius dashboard . \
  --secret key.sec --public key.pub --framework nist-800-53   # also sign the Evidence view
asclepius dashboard --no-scan         # explore a bundled real sample (no scan)
asclepius dashboard . --build ./site  # write the static pack to ./site/ and exit (don't serve)
asclepius dashboard --serve ./site    # serve a pack that --build wrote: no scan, no file written
```

Open the page with `asc dashboard` or `asc dashboard --serve DIR`. Do not use another web server:
the page holds your crypto inventory, and these two commands bind the loopback address only.

`--serve` serves a directory that `--build` of the same asclepius version wrote. Each web file in it
must equal the file that ships with the tool. A build of another version, or a build with a changed
file, is refused: build it again. The command serves only the web files and the data files below.
Any other file in the directory, and any symbolic link, gets "not found".

`asc` and `asclepius` are the same command. Flags: `--port` (default 8787, `0` = auto), `--host`
(default `127.0.0.1`), `--no-open`, `--insecure` (allow a non-loopback bind — exposes your inventory),
`--pack`, `--build DIR`, `--serve DIR`.

## How it gets data

The dashboard renders asclepius's normal output — nothing bespoke:

| File | Produced by | Drives |
|------|-------------|--------|
| `results.json` | `asc pq-scan <path> --format json` | Overview (the counts and the scope), Exposure, Migration |
| `attestation.json` (+ `.sig`) | `asc attest <path> …` | Overview (the determination) and Evidence |
| `migration.json` | `asc migrate <path>` | the migration plan as data |

`asc dashboard` writes these into the directory it serves. Loading order (all offline):

1. files dropped onto the page or chosen via **Load scan**;
2. `fetch('./results.json')` + `fetch('./attestation.json')` (when served over http, e.g. `asc dashboard`);
3. `window.ASC_SAMPLE` from `sample-data.js` — a **real captured scan**, shown as the default demo.

Deep-link a view with `#overview`, `#exposure`, `#migration` or `#evidence`, and a filter or an item with
`#exposure?risk=shor`, `#migration?module=tls-ingress` or `&item=<id>`.

## What the page shows

- The bundled sample shows only when the served directory has neither `results.json` nor
  `attestation.json`. An attestation alone shows by itself, with the inventory from its findings.
- A file that the page cannot use is named with the reason ("results.json could not be read: …"),
  and the other files show. A damaged file is never shown in part.
- `asc dashboard --build` does not apply the ignore list of a policy file, as `asc attest` does not.
  The page shows every finding. A `results.json` of `asc pq-scan` with a policy states how many
  findings it set aside (`gating.suppressed`): the page counts them as a reason that the scan is not
  certified, and does not report them as a second scan.

- A `results.json` of `pq-scan --ast` (`ast_scan` true) can differ from the attestation, because
  `attest` never reads the syntax tree. The page shows that as information with the number of
  differing findings, never as silence, and only when each differing finding is in a `.py` file
  under the attestation's scanned path, neither file is empty, a differing file has findings in
  both, and the rule pack is the same. Any other difference is the warning "do not describe the
  same scan". `results.json` is not signed: this rule limits what one field of it can explain; it
  does not prove that the two files are of one scan.

## Offline & honest by design

- **No network.** The fonts are bundled files (no font service); all CSS and JavaScript are local
  files, with no inline style or script; `fetch` only ever targets same-directory files.
- **Loopback only.** `asc dashboard` binds `127.0.0.1` and refuses a public host without `--insecure` —
  the dashboard discloses your crypto inventory. It answers only a request that names its own host.
- **Strict answers.** Each answer has a Content-Security-Policy that lets the page load its own files
  only, so the browser blocks a request to another origin. The server sets each content type itself.
- **The tool is the trust root, not the UI.** The "Integrity check" panel shows the SHA-256 of
  `attestation.json` as read (compare it with `sha256sum`), compares the CBOM file with the hash that
  the attestation states, compares the summary counts with the findings, and compares `results.json`
  with the attestation. When the two files do not describe the same scan, a warning shows on every
  view. The panel does **not** check the ML-DSA-65 signature: `asc verify` does that. Without a
  browser crypto API (plain http to another host) it says "Hash not available in this context".
- **No fabricated metrics.** Every row maps to a real finding: `file:line`, source module, occurrence
  count, confidence, CWE, and the disclosed coverage scope of the signed attestation.

## Files

The page is a set of ES modules with no build step. Each file has one concern. A browser loads
modules only from a server, so open the page with `asc dashboard` or `asc dashboard --serve DIR`.

| File | What it is |
|------|------------|
| `index.html` | the shell; it links the four style sheets and loads `app.js` as a module. No inline style or script |
| `tokens.css` | the palette (checked for contrast and colour-vision separation) and the type scale. The only file with colour values |
| `fonts.css`, `layout.css`, `components.css` | the two fonts, the frame of the page, the parts of the views |
| `AtkinsonHyperlegibleNext-Variable.woff2`, `AtkinsonHyperlegibleMono-Variable.woff2`, `OFL.txt` | the two bundled fonts, unchanged, and their licence (SIL OFL 1.1). Source and hashes: `NOTICE` |
| `app.js` | the wiring: the only owner of state, the render loop, the keyboard and the file drop |
| `model.js` | a scan result and an attestation to a view model (pure: no DOM) |
| `route.js` | the address of the page to its state and back (pure) |
| `integrity.js` | the SHA-256 and consistency checks of the integrity panel, and the signing module that a statement names (pure) |
| `signer-builds.js` | the module builds that this version accepts: generated from `data/signer-builds.json` by `scripts/gen-web-sample.py` |
| `loader.js` | dropped and picked files, and the files that `asc dashboard` serves |
| `dom.js` | the one DOM helper: text from data becomes text nodes only |
| `ui.js` | small helpers that every view shares |
| `shell.js` | the side menu, the header and the banner |
| `view-exposure.js`, `view-migration.js`, `view-evidence.js` | one view each |
| `panel-detail.js` | the detail panel of one primitive |
| `dialog-integrity.js` | the integrity check panel |
| `sample-data.js` | default demo: a real captured scan (`export const ASC_SAMPLE`), written by `scripts/gen-web-sample.py` |
| `results.sample.json`, `attestation.sample.json` | the same sample as standalone files |

The tests of the pure modules are in `python/tests/web/` (`node --test`). `scripts/render-web-text.mjs`
prints the text of each view, so a change of the code can be compared with the text before it.
