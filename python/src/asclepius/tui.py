"""Interactive terminal dashboard (curses) for post-quantum readiness scans.

The terminal twin of `asc dashboard` — for the air-gapped enclave or the SSH session where there is
no browser (the place asclepius is built to run). **Zero dependencies** (stdlib `curses`, Unix
terminals); renders the *same real scan output* as the web dashboard in three views:

    EXPOSURE   what breaks first (Shor-breakable crypto, ranked, with file:line)
    MIGRATION  transition state by primitive (Vulnerable / Weakened / PQ-Safe / Dependencies)
    EVIDENCE   the readiness determination + its disclosed coverage scope (+ signer, if signed)

Keys:  Tab / ← →  switch view    ↑ ↓ / j k  move    Enter  detail    r  re-scan    q  quit
"""

from __future__ import annotations

import math
import time
from typing import Callable

from asclepius.engine import ACTIONABLE_RELEVANCE, finding_relevance
from asclepius.report import _algo_name

# category -> (label, key, QSL); mirrors the web dashboard's RISK map.
_RISK = {
    "quantum-vulnerable": ("SHOR-BREAKABLE", "shor", "0"),
    "quantum-weakened": ("GROVER-WEAKENED", "grover", "1"),
    "quantum-safe": ("PQC-SAFE", "safe", "5"),
    "quantum-dependency": ("DEPENDENCY", "dep", "-"),
}
_TARGET = {"RSA": "ML-KEM-1024 / ML-DSA-87", "ECC": "ML-KEM-1024 / ML-DSA-87",
           "Symmetric": "AES-256-GCM", "Hash": "SHA-384"}


def _family(name: str) -> str:
    n = name.upper()
    if n.startswith("RSA"):
        return "RSA"
    if any(k in n for k in ("ELLIPTIC", "ECDSA", "ECDH", "CURVE", "X25519", "ED25519")) or " EC " in f" {n} ":
        return "ECC"
    if "ML-KEM" in n or "KYBER" in n:
        return "ML-KEM"
    if "ML-DSA" in n or "DILITHIUM" in n:
        return "ML-DSA"
    if any(k in n for k in ("SLH-DSA", "SPHINCS", "FN-DSA", "FALCON")):
        return "SLH-DSA"
    if any(k in n for k in ("SHA", "MD5", "HASH")):
        return "Hash"
    if any(k in n for k in ("DES", "RC4", "AES", "SYMMETRIC", "CHACHA")):
        return "Symmetric"
    return name.replace("/", " ").split()[0] if name.strip() else name


_ROLE_RANK = {"key-establishment": 0, "unknown": 1, "signature": 2}


def _module_of(location: str) -> str:
    path = str(location).split(":")[0]
    seg = [s for s in path.split("/") if s]
    return seg[-2] if len(seg) >= 2 else (seg[0] if seg else path)


def build_model(findings: list[dict], attestation: dict | None) -> dict:
    """Group findings into cryptographic assets (mirrors the web dashboard's normalize())."""
    groups: dict[str, dict] = {}
    for f in findings:
        cat = f.get("category", "")
        is_dep = cat == "quantum-dependency"
        name = str(f.get("detail", "")).split(" (")[0].strip() if is_dep else _algo_name(f.get("detail", ""))
        key = f"{cat}::{name}"
        g = groups.get(key)
        if g is None:
            fam = "Dependency" if is_dep else _family(name)
            label, rkey, qsl = _RISK.get(cat, _RISK["quantum-weakened"])
            tgt = "- already PQ" if rkey == "safe" else _TARGET.get(fam, "ML-KEM / ML-DSA")
            g = groups[key] = {
                "name": name, "family": fam, "category": cat, "risk": rkey,
                "label": label, "qsl": qsl, "target": tgt,
                "detail": f.get("detail", ""), "ecosystem": f.get("ecosystem", ""),
                "confidence": "high", "occ": [], "modules": set(),
                "exposure_years": None, "exposure_role": "unknown",
            }
        exp = f.get("exposure") or {}
        years = exp.get("exposure_years")
        if isinstance(years, int) and (g["exposure_years"] is None or years > g["exposure_years"]):
            g["exposure_years"], g["exposure_role"] = years, str(exp.get("role", "unknown"))
        loc = f.get("location", "")
        rel = finding_relevance(loc, f.get("detail", ""))
        g["occ"].append({"location": loc, "confidence": f.get("confidence", "high"), "relevance": rel})
        g["modules"].add(_module_of(loc))
        if f.get("confidence") == "low":
            g["confidence"] = "low"

    assets = []
    for g in groups.values():
        g["count"] = len(g["occ"])  # all occurrences (incl. doc/test/config mentions)
        g["acount"] = sum(1 for o in g["occ"] if o["relevance"] in ACTIONABLE_RELEVANCE)  # live source/cert
        g["modlist"] = sorted(g["modules"])
        # sort occurrences so actionable (source/cert) come first when shown
        g["occ"].sort(key=lambda o: o["relevance"] not in ACTIONABLE_RELEVANCE)
        assets.append(g)

    def pick(k):
        return [a for a in assets if a["risk"] == k]
    vuln, weak, safe, dep = pick("shor"), pick("grover"), pick("safe"), pick("dep")
    base = len(vuln) + len(weak) + len(safe)
    actionable = sum(a["acount"] for a in assets)
    return {
        "assets": assets, "vuln": vuln, "weak": weak, "safe": safe, "dep": dep,
        # most exposed first (the exposure score, risk.py); an asset with no score keeps the old order
        "exposure": sorted(vuln + weak, key=lambda a: (
            a["exposure_years"] is None, -(a["exposure_years"] or 0), _ROLE_RANK.get(a["exposure_role"], 1),
            a["risk"] != "shor", -a["acount"], -a["count"])),
        "counts": {"shor": len(vuln), "grover": len(weak), "safe": len(safe), "dep": len(dep)},
        "transition": round(len(safe) / base * 100) if base else 0,
        "findings_total": sum(a["count"] for a in assets),
        "findings_actionable": actionable,
        "attestation": attestation,
    }


def build_estate_model(results: list) -> dict:
    """Estate scorecard from many per-repo scans: results = [(name, path, findings), ...].
    `findings` is None when the scan of that repo FAILED: it is marked, counted and sorted first —
    a repo we could not scan is unknown, never clean.

    Each repo gets a full single-repo model (so drilling in reuses the normal views); the estate
    rolls them up for the migration-progress scorecard. Repos sort most-at-risk first.
    """
    repos = []
    tot = {"shor": 0, "grover": 0, "safe": 0, "dep": 0}
    actionable = 0
    for name, path, findings in results:
        m = build_model(findings or [], None)
        m["scan_failed"] = findings is None
        m["repo_name"] = name
        m["repo_path"] = path
        repos.append(m)
        for k in tot:
            tot[k] += m["counts"][k]
        actionable += m["findings_actionable"]
    repos.sort(key=lambda r: (not r["scan_failed"], -r["counts"]["shor"], -r["findings_actionable"],
                              r["repo_name"].lower()))
    base = tot["shor"] + tot["grover"] + tot["safe"]
    return {
        "is_estate": True,
        "repos": repos,
        "repos_failed": sum(1 for r in repos if r["scan_failed"]),
        "counts": tot,
        "transition": round(tot["safe"] / base * 100) if base else 0,
        "findings_actionable": actionable,
        "findings_total": sum(r["findings_total"] for r in repos),
    }


# ---------------------------------------------------------------------------
# curses front end
# ---------------------------------------------------------------------------
_VIEWS = ("EXPOSURE", "MIGRATION", "EVIDENCE")

# Loading-screen flavour: alchemical / planetary glyphs orbit the Rod of Asclepius while a
# hex "digest" streams and the lattice (ML-KEM/ML-DSA are lattice-based) is "cast".
_HALO = "✶✦◇◆○●☿☉☾⬢✧†"
_HEX = "0123456789abcdef"
_PHRASES = [
    "divining cryptographic primitives",
    "casting the lattice · ML-KEM / ML-DSA",
    "tracing Shor's shadow through the tree",
    "transmuting RSA → ML-DSA",
    "weaving the serpent's ward",
    "harvest-now, decrypt-never",
    "sealing the attestation",
]
_SERPENT_BODY = "§ζ"  # alternating scale glyphs, shimmer as the frame advances


def _init_palette() -> bool:
    """start_color + brass/red/amber/green/dim pairs over the terminal's own background."""
    import curses
    try:
        curses.start_color()
        curses.use_default_colors()
    except curses.error:
        return False
    c256 = curses.COLORS >= 256
    pals = (179, 167, 178, 108, 244) if c256 else (
        curses.COLOR_YELLOW, curses.COLOR_RED, curses.COLOR_YELLOW, curses.COLOR_GREEN, curses.COLOR_WHITE)
    for i, fg in enumerate(pals, start=1):
        try:
            curses.init_pair(i, fg, -1)
        except curses.error:
            pass
    return True


def _draw_loading(stdscr, frame: int, subject: str) -> None:
    """One frame of the mystic/cryptographic loading animation (drawn while the scan runs)."""
    import curses
    maxy, maxx = stdscr.getmaxyx()
    has = False
    try:
        has = curses.has_colors()
    except curses.error:
        pass

    def col(i):
        return curses.color_pair(i) if has else 0

    BR, GR, DM = col(1), col(4), col(5)
    BOLD = curses.A_BOLD

    def put(y, x, s, a=0):
        if 0 <= y < maxy and 0 <= x < maxx:
            try:
                stdscr.addstr(y, x, s[: max(0, maxx - x - 1)], a)
            except curses.error:
                pass

    stdscr.erase()
    cx = maxx // 2
    put(1, max(0, cx - 11), "⚕  A S C L E P I U S", BR | BOLD)
    put(2, max(0, cx - 11), "CRYPTOGRAPHIC ASSURANCE", DM)

    if maxy < 16 or maxx < 46:  # small-terminal fallback — pure-ASCII rune spinner
        spin = "+x*X"[frame % 4]
        put(maxy // 2, max(0, cx - 9), f"{spin}  scanning the sigil  {spin}", BR | BOLD)
        put(maxy // 2 + 2, 2, subject, DM)
        put(maxy - 1, 2, "press q to cancel", DM)
        return

    cy = 5
    sh = min(11, maxy - 12)          # staff height
    midy = cy + sh // 2
    rx = min(22, cx - 6)
    ry = max(3, sh // 2 + 1)

    # orbiting halo of alchemical glyphs (one brightened as the "leading" rune)
    lead = (frame // 3) % len(_HALO)
    for k, g in enumerate(_HALO):
        ang = frame * 0.13 + k * (2 * math.pi / len(_HALO))
        gx = cx + int(round(rx * math.cos(ang)))
        gy = midy + int(round(ry * math.sin(ang)))
        put(gy, gx, g, (BR | BOLD) if k == lead else DM)

    # hex "digest" streaming down both flanks
    for flank in (cx - rx - 3, cx + rx + 2):
        for r in range(sh):
            h = _HEX[(frame * 7 + flank * 5 + r * 11) % 16] + _HEX[(frame * 13 + flank * 3 + r * 7) % 16]
            put(cy + r, flank, h, DM)

    # the Rod of Asclepius — a serpent winding the staff (sine-woven, undulating per frame)
    put(cy - 1, cx, "⚕", BR | BOLD)
    for r in range(sh):
        y = cy + r
        put(y, cx, "║", BR)
        off = int(round(2.6 * math.sin(r * 0.7 + frame * 0.4)))
        if r == 0:
            put(y, cx + off, "◓", GR | BOLD)            # serpent head
        else:
            put(y, cx + off, _SERPENT_BODY[(r + frame) % 2], GR)
    put(cy + sh, max(0, cx - 2), "╚═╧═╝", BR)

    # indeterminate shimmer bar (bounces L<->R)
    bw = min(30, maxx - 10)
    p = frame % (2 * bw)
    p = p if p < bw else (2 * bw - p)
    bar = "".join("▓" if abs(j - p) < 2 else "░" for j in range(bw))
    put(cy + sh + 2, max(0, cx - bw // 2), bar, BR)

    # cycling mystic-crypto incantation + the subject being scanned
    msg = _PHRASES[(frame // 14) % len(_PHRASES)]
    spin = "|/-\\"[frame % 4]
    line = f"{spin}  {msg} …"
    put(cy + sh + 4, max(0, cx - len(line) // 2), line, BR | BOLD)
    put(cy + sh + 5, max(0, cx - min(len(subject), maxx - 6) // 2), subject, DM)
    put(maxy - 1, 2, "press q to cancel", DM)


def _module_lines(signer: dict) -> tuple[str, str]:
    """The signing module that a statement names, as stated by the file, by the rule of `asc verify`.
    The terminal dashboard checks no signature."""
    from . import signing

    _clean = signing._clean       # one line, control characters removed: the text goes to a terminal
    if not isinstance(signer, dict) or "module" not in signer:
        return "this statement names no signing module", ""
    module = signer["module"]
    form, _reason = signing.module_form(module)
    if form is None:
        build = module.get("build") if isinstance(module, dict) else None
        return _clean(f"unknown: this asclepius does not accept the module that the file names (build {build})"), ""
    head = f"{module['name']} {module['version']}, build {module['build']}"
    text = f"{head}, certificate {module['certificate']}" if form == "release" else \
        f"{head}: a development build of the signer, with no certificate"
    return _clean(text), _clean(f"{module['program']} on {module['platform']}")


class _UI:
    def __init__(self, stdscr, model: dict, subject: str, rescan: Callable[[], dict]):
        self.scr = stdscr
        self.subject = subject
        self.rescan = rescan
        # Estate mode: model is a multi-repo scorecard. self.repo None = scorecard; set = drilled into
        # that repo's normal single-repo views (which reuse everything below).
        self.estate = model if model.get("is_estate") else None
        self.repo = None
        self.rsel = 0   # estate scorecard row selection
        self.model = None if self.estate else model
        self.view = 0
        self.sel = 0
        self.top = 0
        self.show_all = False  # exposure: actionable source/cert only (default) vs all incl. mentions
        self.detail = None  # selected asset for the detail overlay
        self.detail_scroll = 0  # remediation overlay scroll offset

    # -- color setup: brass/red/amber/green/dim over the terminal's own background --
    def _colors(self):
        self.has_color = _init_palette()

    def _c(self, i):
        import curses
        return curses.color_pair(i) if getattr(self, "has_color", False) else 0

    def _risk_attr(self, key):
        return self._c({"shor": 2, "grover": 3, "safe": 4, "dep": 5}.get(key, 5))

    def _put(self, y, x, text, attr=0):
        """Bounds-safe addstr: clip to the screen, swallow edge errors."""
        import curses
        maxy, maxx = self.scr.getmaxyx()
        if y < 0 or y >= maxy or x < 0 or x >= maxx:
            return
        text = str(text)[: maxx - x - 1]
        try:
            self.scr.addstr(y, x, text, attr)
        except curses.error:
            pass

    def run(self):
        import curses
        curses.curs_set(0)
        self._colors()
        self.scr.keypad(True)               # translate arrow keys to KEY_* (not raw ESC sequences)
        try:
            curses.set_escdelay(25)         # resolve ESC-prefixed sequences fast (Py 3.9+)
        except (AttributeError, curses.error):
            pass
        while True:
            self._draw()
            ch = self.scr.getch()
            if ch == 27:
                # keypad() didn't translate the arrow (some terminals/PTYs) — decode it ourselves.
                ch = self._esc_seq()
            if self.detail is not None:
                if ch in (curses.KEY_DOWN, ord("j")):
                    self.detail_scroll += 1
                elif ch in (curses.KEY_UP, ord("k")):
                    self.detail_scroll = max(0, self.detail_scroll - 1)
                else:
                    self.detail = None  # any other key closes the overlay
                continue
            # --- estate scorecard: choose a repo to drill into ---
            if self.estate is not None and self.repo is None:
                repos = self.estate["repos"]
                if ch in (ord("q"), ord("Q")):
                    break
                elif ch in (curses.KEY_DOWN, ord("j")):
                    self.rsel = min(self.rsel + 1, max(0, len(repos) - 1))
                elif ch in (curses.KEY_UP, ord("k")):
                    self.rsel = max(0, self.rsel - 1)
                elif ch in (curses.KEY_ENTER, 10, 13, curses.KEY_RIGHT, ord("l")):
                    if repos:
                        self.repo = self.rsel
                        self.model = repos[self.rsel]
                        self.view = self.sel = self.top = 0
                        self.show_all = False
                elif ch in (ord("r"), ord("R")):
                    self._rescan_now()
                continue
            # NB: a bare ESC must NOT quit — only `q` quits (an arrow is an ESC-prefixed sequence).
            if ch in (ord("q"), ord("Q")):
                break
            elif ch in (curses.KEY_BACKSPACE, 127, 8, ord("b")) and self.estate is not None:
                self.repo = None  # back to the estate scorecard
                self.model = None
                self.sel = self.top = 0
            elif ch in (ord("\t"), curses.KEY_RIGHT, ord("l")):
                self.view = (self.view + 1) % 3
                self.sel = self.top = 0
            elif ch in (curses.KEY_LEFT, ord("h")):
                self.view = (self.view - 1) % 3
                self.sel = self.top = 0
            elif ch in (ord("1"), ord("2"), ord("3")):
                self.view = ch - ord("1")
                self.sel = self.top = 0
            elif ch in (curses.KEY_DOWN, ord("j")):
                self._move(1)
            elif ch in (curses.KEY_UP, ord("k")):
                self._move(-1)
            elif ch in (curses.KEY_ENTER, 10, 13):
                if self.view == 0:
                    rows = self._exposure_rows()
                    if rows:
                        self.detail = rows[min(self.sel, len(rows) - 1)]
                        self.detail_scroll = 0
            elif ch in (ord("a"), ord("A")):  # toggle: actionable source/cert  <->  all (incl. mentions)
                self.show_all = not self.show_all
                self.sel = self.top = 0
            elif ch in (ord("r"), ord("R")):
                self._rescan_now()

    def _rescan_now(self):
        self._put(0, 0, " re-scanning... ", self._c(1))
        self.scr.refresh()
        try:
            res = self.rescan()
        except Exception:  # noqa: BLE001 — keep the UI alive on a scan error
            return
        if res.get("is_estate"):
            self.estate, self.repo, self.model = res, None, None
        else:
            self.estate, self.model = None, res
        self.sel = self.top = self.rsel = 0

    def _esc_seq(self):
        """Decode a raw ESC-prefixed arrow sequence (ESC [ A/B/C/D or ESC O A/B/C/D) -> KEY_*.

        A fallback for terminals/PTYs where curses keypad() doesn't translate arrows itself; returns
        27 (bare ESC) when the following bytes aren't a recognised cursor sequence.
        """
        import curses
        self.scr.nodelay(True)
        a = self.scr.getch()
        b = self.scr.getch() if a != -1 else -1
        self.scr.nodelay(False)
        return {
            (91, 65): curses.KEY_UP, (79, 65): curses.KEY_UP,
            (91, 66): curses.KEY_DOWN, (79, 66): curses.KEY_DOWN,
            (91, 67): curses.KEY_RIGHT, (79, 67): curses.KEY_RIGHT,
            (91, 68): curses.KEY_LEFT, (79, 68): curses.KEY_LEFT,
        }.get((a, b), 27)

    def _exposure_rows(self):
        """At-risk assets shown in the Exposure queue: actionable source/cert by default; all
        (incl. doc/test/config mentions) when show_all is toggled on."""
        if self.model is None:
            return []
        rows = self.model["exposure"]
        return rows if self.show_all else [a for a in rows if a["acount"] > 0]

    def _move(self, d):
        if self.view != 0:
            return
        n = len(self._exposure_rows())
        if n:
            self.sel = max(0, min(self.sel + d, n - 1))

    # ----- drawing -----
    def _draw(self):
        self.scr.erase()
        maxy, maxx = self.scr.getmaxyx()
        if self.estate is not None and self.repo is None:
            self._estate(maxy, maxx)
        else:
            self._chrome(maxx)
            if self.view == 0:
                self._exposure(maxy, maxx)
            elif self.view == 1:
                self._migration(maxy, maxx)
            else:
                self._evidence(maxy, maxx)
        self._footer(maxy, maxx)
        if self.detail is not None:
            self._overlay(maxy, maxx)
        self.scr.refresh()

    def _chrome(self, maxx):
        if self.model is None:
            return
        a = self.model["attestation"] or {}
        brass = self._c(1) | self._bold()
        self._put(0, 1, "⚕ ASCLEPIUS", brass)
        self._put(0, 14, "CRYPTOGRAPHIC ASSURANCE", self._c(5))
        tag = "AIR-GAPPED · NO EGRESS"
        self._put(0, max(1, maxx - len(tag) - 1), tag, self._c(4))
        signer = (a.get("signer") or {}).get("key_id", "unsigned")
        algo = (a.get("signer") or {}).get("algorithm", "ML-DSA-65")
        self._put(1, 1, f"subject: {self.subject}", self._c(5))
        sline = f"{algo} · {signer}"
        self._put(1, max(1, maxx - len(sline) - 1), sline, self._c(1) if a.get("signer") else self._c(5))
        # tab bar
        x = 1
        for i, name in enumerate(_VIEWS):
            label = f" {name} "
            attr = (self._c(1) | self._reverse()) if i == self.view else self._c(5)
            self._put(2, x, label, attr)
            x += len(label) + 2
        self._put(3, 1, "─" * (maxx - 2), self._c(5))

    def _bold(self):
        import curses
        return curses.A_BOLD

    def _reverse(self):
        import curses
        return curses.A_REVERSE

    def _estate(self, maxy, maxx):
        """Per-repo migration scorecard — the estate landing page. Enter drills into a repo."""
        e = self.estate
        repos = e["repos"]
        c = e["counts"]
        self._put(0, 1, "⚕ ASCLEPIUS  ESTATE", self._c(1) | self._bold())
        tag = "AIR-GAPPED · NO EGRESS"
        self._put(0, max(1, maxx - len(tag) - 1), tag, self._c(4))
        summary = (f"{len(repos)} repos  ·  {e['transition']}% PQ-safe share  ·  "
                   f"{e['findings_actionable']} actionable  ·  "
                   f"SHOR {c['shor']}  GROVER {c['grover']}  SAFE {c['safe']}")
        self._put(1, 1, summary, self._c(5))
        self._put(2, 1, "─" * max(0, maxx - 2), self._c(5))
        self._put(4, 2, f"{'REPOSITORY':<28}{'MIGRATED':<10}{'SHOR':<6}{'WEAK':<6}{'SAFE':<6}TOP RISK", self._c(5))
        body_top = 5
        height = max(1, maxy - body_top - 2)
        if self.rsel < self.top:
            self.top = self.rsel
        elif self.rsel >= self.top + height:
            self.top = self.rsel - height + 1
        if not repos:
            self._put(6, 4, "no repositories found under this path", self._c(5))
            return
        for idx in range(self.top, min(len(repos), self.top + height)):
            r = repos[idx]
            cc = r["counts"]
            y = body_top + (idx - self.top)
            top = (r["exposure"][0]["name"][:26] if r["exposure"] else "— none")
            line = (f"{r['repo_name'][:26]:<28}{str(r['transition']) + '%':<10}"
                    f"{cc['shor']:<6}{cc['grover']:<6}{cc['safe']:<6}{top}")
            if r.get("scan_failed"):
                line = f"{r['repo_name'][:26]:<28}SCAN FAILED — not scanned, NOT clean"
            if idx == self.rsel:
                self._put(y, 2, line[: maxx - 4].ljust(maxx - 4), self._reverse())
            else:
                attr = self._c(2) if cc["shor"] or r.get("scan_failed") else (
                    self._c(3) if cc["grover"] else self._c(4))
                self._put(y, 2, line, attr)

    def _exposure(self, maxy, maxx):
        m = self.model
        if m is None:
            return
        c = m["counts"]
        self._put(5, 2, f"SHOR-BREAKABLE {c['shor']}", self._c(2) | self._bold())
        self._put(5, 24, f"GROVER-WEAKENED {c['grover']}", self._c(3) | self._bold())
        self._put(5, 50, f"PQC-SAFE {c['safe']}", self._c(4) | self._bold())
        act, tot = m["findings_actionable"], m["findings_total"]
        mentions = tot - act
        if self.show_all:
            sub = f"ALL {tot} occurrences incl. {mentions} doc/test/config mentions  ·  'a' = source only"
        else:
            sub = f"{act} live source/cert  ·  {mentions} doc/test/config mentions hidden  ·  'a' = show all"
        self._put(6, 2, sub[: maxx - 4], self._c(5))
        hdr = f"{'#':>3}  {'PRIMITIVE':<26}{'RISK':<16}{'QSL':<4}{'OCC':<5}LOCATION"
        self._put(8, 2, hdr, self._c(5))
        rows = self._exposure_rows()
        if self.sel >= len(rows):
            self.sel = max(0, len(rows) - 1)
        body_top, body_bot = 9, maxy - 2
        height = body_bot - body_top
        if self.sel < self.top:
            self.top = self.sel
        elif self.sel >= self.top + height:
            self.top = self.sel - height + 1
        if not rows:
            scope = "scanned scope" if self.show_all else "source/cert"
            self._put(11, 4, f"No at-risk cryptography in {scope}.  ✓", self._c(4))
            return
        for idx in range(self.top, min(len(rows), self.top + height)):
            a = rows[idx]
            y = body_top + (idx - self.top)
            sel = idx == self.sel
            n = a["count"] if self.show_all else a["acount"]
            loc = a["occ"][0]["location"]  # occurrences are sorted actionable-first
            if n > 1:
                loc += f"  +{n - 1}"
            line = f"{idx + 1:>3}  {a['name'][:24]:<26}{a['label']:<16}{a['qsl']:<4}{n:<5}{loc}"
            base = self._reverse() if sel else 0
            self._put(y, 2, line[: maxx - 4].ljust(maxx - 4) if sel else line, base or self._risk_attr(a["risk"]))

    def _migration(self, maxy, maxx):
        m = self.model
        if m is None:
            return
        pct = m["transition"]
        bar_w = max(10, min(40, maxx - 30))
        filled = round(bar_w * pct / 100)
        self._put(5, 2, f"{pct}% POST-QUANTUM TRANSITION", self._c(1) | self._bold())
        self._put(5, 28, "[" + "█" * filled + "·" * (bar_w - filled) + "]", self._c(1))
        cols = [("VULNERABLE", 2, m["vuln"]), ("WEAKENED", 3, m["weak"]),
                ("PQ-SAFE", 4, m["safe"]), ("DEPENDENCIES", 5, m["dep"])]
        y = 7
        for title, cp, items in cols:
            if y >= maxy - 2:
                break
            self._put(y, 2, f"{title} ({len(items)})", self._c(cp) | self._bold())
            y += 1
            for a in items:
                if y >= maxy - 2:
                    break
                arrow = "" if a["risk"] in ("safe", "dep") else f"  → {a['target']}"
                tag = "  ✓ ACVP·SPARK" if a["risk"] == "safe" else arrow
                mod = a["modlist"][0] if a["modlist"] else a["ecosystem"]
                self._put(y, 4, f"{a['name'][:30]:<32}{mod:<18}{tag}", self._risk_attr(a["risk"]))
                y += 1
            y += 1

    def _evidence(self, maxy, maxx):
        if self.model is None:
            return
        a = self.model["attestation"]
        if not a:
            self._put(6, 2, "No attestation built. Run `asc attest` for signed evidence.", self._c(5))
            return
        subj = a.get("subject", {})
        cov = a.get("coverage", {})
        sumy = a.get("summary", {})
        signer = a.get("signer", {})
        ready = a.get("quantum_ready", False)
        self._put(5, 2, "DETERMINATION", self._c(5))
        if ready:
            self._put(5, 18, "QUANTUM-READY ✓", self._c(4) | self._bold())
        else:
            msg = f"NOT QUANTUM-READY — {sumy.get('quantum_vulnerable', 0)} SHOR-BREAKABLE"
            self._put(5, 18, msg, self._c(2) | self._bold())
        algo = signer.get("algorithm", "ML-DSA-65")
        kid = signer.get("key_id", "(unsigned - run asc attest --secret)")
        trunc = "   (digest truncated)" if subj.get("digest_truncated") else ""
        arch = str(cov.get("archives_unexamined", "-"))
        if cov.get("archives_unexamined"):
            arch += "  (.whl/.jar/.tar NOT extracted)"
        module_line, program_line = _module_lines(signer)
        rows = [
            ("SIGNER", f"{algo}  ·  {kid}"),
            ("SIGNING MODULE", "as stated by the file (the signer's own statement; run asc verify to check it)"),
            ("", module_line),
            ("", program_line),
            ("SCANNED-TREE DIGEST", subj.get("content_digest", "-")),
            ("FILES SCANNED", f"{subj.get('files_scanned', '-')}{trunc}"),
            ("", ""),
            ("DISCLOSED SCOPE", "a clean result is only as good as what was scanned:"),
            ("  excluded dirs", "  ".join(cov.get("excluded_dirs", [])) or "-"),
            ("  max depth", str(cov.get("max_depth", "-"))),
            ("  archives unexamined", arch),
            ("  scans run", "  ·  ".join(cov.get("scans", [])) or "-"),
            ("  not covered", "  ·  ".join(cov.get("excluded_classes", [])) or "-"),
            ("  rule pack sha256", str((a.get("pack") or {}).get("sha256") or "-")),
            ("  cbom sha256", str((a.get("cbom") or {}).get("sha256") or "-")),
        ]
        y = 7
        for k, v in rows:
            if y >= maxy - 3:
                break
            if k:
                self._put(y, 2, f"{k:<22}", self._c(5))
            self._put(y, 25 if k.strip() else 4, v, self._c(1) if k == "SIGNER" and signer.get("key_id") else 0)
            y += 1
        for ctl in a.get("controls", []):
            if y >= maxy - 3:
                break
            self._put(y, 2, f"{ctl.get('framework', ''):<22}", self._c(1))
            ident = " ".join(x for x in (ctl.get("revision", ""), ctl.get("control", "")) if x)
            self._put(y, 25, f"{ident}  {ctl.get('statement', '')}".strip(), 0)
            y += 1
        if a.get("controls_note") and y < maxy - 3:
            self._put(y, 2, str(a["controls_note"])[: maxx - 4], self._c(5))
            y += 1
        crit = a.get("readiness_criterion", "")
        if crit and y < maxy - 3:
            self._put(y + 1, 2, "CRITERION", self._c(5))
            self._wrap(y + 1, 25, maxx - 27, crit)

    def _wrap(self, y, x, width, text):
        words, line = text.split(), ""
        for w in words:
            if len(line) + len(w) + 1 > width:
                self._put(y, x, line)
                y += 1
                line = w
            else:
                line = f"{line} {w}".strip()
        if line:
            self._put(y, x, line)

    def _overlay(self, maxy, maxx):
        """Remediation panel: disambiguated PQ target, library, before→after snippet, steps."""
        a = self.detail
        if a is None:
            return
        from asclepius import mitigation as mit
        from asclepius.report import _CWE

        w = min(86, maxx - 4)
        h = min(maxy - 2, 30)
        y0, x0 = (maxy - h) // 2, (maxx - w) // 2
        inner = w - 4
        for i in range(h):
            self._put(y0 + i, x0, " " * w, self._reverse())

        NORM = self._reverse()
        HEAD = self._c(1) | self._bold() | self._reverse()
        ACC = self._c(1) | self._reverse()
        DIM = self._c(5) | self._reverse()
        GRN = self._c(4) | self._bold() | self._reverse()

        # dominant language among the actionable (source/cert) occurrences -> the right library/snippet
        langs = [lg for lg in (mit.language_of(o["location"]) for o in a["occ"]
                               if o["relevance"] in ACTIONABLE_RELEVANCE) if lg]
        lang = max(set(langs), key=langs.count) if langs else ""
        m = mit.mitigation_for(a["name"])
        cwe = " · ".join(_CWE.get(a["category"], [])) or "-"

        lines: list[tuple[str, int]] = []

        def row(s: str = "", attr: int = NORM) -> None:
            lines.append((s, attr))

        row(f"{a['family']} · {a['label']} (QSL {a['qsl']}) · {cwe} · "
            f"{a['count']} occ ({a.get('acount', 0)} live source/cert)", DIM)
        row(f"modules: {', '.join(a['modlist']) or a['ecosystem'] or '-'}", DIM)
        row()
        if m is None:
            rec = a["detail"].split(" — ", 1)[1] if " — " in a["detail"] else a["target"]
            row("→ " + rec, ACC)
        else:
            row(m.summary, NORM)
            row()
            row("MIGRATE TO", ACC)
            for u in m.usages:
                tail = f"  ·  hybrid {u.hybrid}" if u.hybrid else ""
                row(f"  {u.kind:<13}{u.classical}  →  {u.pq_target}{tail}", GRN)
                row(f"  {'':<13}higher strength: {u.strong_target}", DIM)
            if m.extra:
                row(f"  ({m.extra})", DIM)
            row()
            lib = mit.library_for(lang)
            row(f"LIBRARY · {lang or 'any language'}", ACC)
            row(f"  {lib.name}", NORM)
            row(f"  {lib.install}", DIM)
            row(f"  add to {lib.manifest}", DIM)
            row()
            row("STEPS", ACC)
            for i, st in enumerate(m.steps, 1):
                row(f"  {i}. {st}", NORM)
            snip = mit.snippet_for(lang, m.usages[0].kind) if lang else None
            if snip:
                before, after = snip
                row()
                row("BEFORE  (classical)", DIM)
                for ln in before.splitlines():
                    row("  " + ln, NORM)
                row("AFTER  (post-quantum)", DIM)
                for ln in after.splitlines():
                    row("  " + ln, GRN)
        row()
        row("LOCATIONS", DIM)
        for o in a["occ"]:
            tag = "" if o["relevance"] in ACTIONABLE_RELEVANCE else f"  [{o['relevance']}]"
            row(f"  {o['location']}{tag}", NORM)

        self._put(y0, x0 + 2, f" REMEDIATION — {a['name']} "[: inner + 2], HEAD)
        avail = h - 3
        maxscroll = max(0, len(lines) - avail)
        self.detail_scroll = max(0, min(self.detail_scroll, maxscroll))
        top = self.detail_scroll
        for i, (s, attr) in enumerate(lines[top: top + avail]):
            self._put(y0 + 2 + i, x0 + 2, s[:inner], attr)
        hint = " ↑↓ scroll · any other key closes" if maxscroll else " press any key to close"
        if maxscroll:
            hint += f"   [{top + 1}-{min(top + avail, len(lines))}/{len(lines)}]"
        self._put(y0 + h - 1, x0 + 2, hint[:inner], DIM)

    def _footer(self, maxy, maxx):
        if self.estate is not None and self.repo is None:
            keys = "↑↓ move   Enter open repo   r re-scan   q quit"
        else:
            akey = "a all/source   " if self.view == 0 else ""
            back = "b estate   " if self.estate is not None else ""
            keys = f"Tab/←→ view   ↑↓ move   Enter detail   {akey}{back}r re-scan   q quit"
        self._put(maxy - 1, 1, keys[: maxx - 2], self._c(5))


def run(rescan: Callable[[], dict], subject: str) -> int:
    """Drive the curses UI.

    The (potentially slow) scan runs in a worker thread behind a live 'scanning…' screen, so the
    terminal shows feedback immediately and `q` can cancel — never the silent multi-minute freeze you'd
    get scanning a large tree synchronously before curses starts. `rescan()` returns a fresh model.
    """
    import curses
    import locale
    import threading

    try:
        locale.setlocale(locale.LC_ALL, "")  # let curses encode the wide/unicode glyphs
    except locale.Error:
        pass

    state: dict = {"model": None, "error": None, "done": False}

    def worker():
        try:
            state["model"] = rescan()
        except BaseException as e:  # noqa: BLE001 — re-raised on the main thread after curses tears down
            state["error"] = e
        finally:
            state["done"] = True

    def _scanning_screen(stdscr) -> bool:
        """Animate the loading screen until the scan finishes; False if the user pressed q to cancel."""
        stdscr.keypad(True)
        stdscr.nodelay(True)
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        i = 0
        while not state["done"]:
            _draw_loading(stdscr, i, subject)
            stdscr.refresh()
            if stdscr.getch() in (ord("q"), ord("Q")):
                return False
            i += 1
            # time.sleep RELEASES the GIL (curses.napms does NOT) — critical so the scan worker
            # thread isn't starved by this animation loop; without it the scan runs ~20x slower.
            time.sleep(0.09)
        stdscr.nodelay(False)
        return True

    def _main(stdscr):
        _init_palette()
        threading.Thread(target=worker, daemon=True).start()
        if not _scanning_screen(stdscr):
            return  # cancelled before the scan finished
        if state["error"] is not None:
            raise state["error"]
        _UI(stdscr, state["model"], subject, rescan).run()

    curses.wrapper(_main)
    return 0
