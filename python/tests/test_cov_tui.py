"""Edge / error-path coverage for the curses TUI (`asclepius.tui`).

Complements tests/test_tui.py (pure model builders) and tests/test_tui_render.py (main draw and
key-handling paths). Here: `_family` fallbacks, curses.error swallowing in every draw helper,
defensive no-model guards, scroll clamping on tiny terminals, text wrapping, the mitigation
caveat line, and `run()`'s locale / curs_set / animation-loop branches. Curses is driven
in-process against a fake window (no TTY needed), same approach as test_tui_render.py.
"""

from __future__ import annotations

import curses
import locale
import time

import pytest

from asclepius import tui

# --------------------------------------------------------------------------- fakes


class FakeScr:
    """curses-window stand-in: scripted getch() queue, records addstr text by row."""

    def __init__(self, keys=(), size=(40, 120), fail_addstr=False):
        self.keys = list(keys)
        self.size = size
        self.fail_addstr = fail_addstr
        self._nodelay = False
        self.rows: dict[int, list[str]] = {}
        self.getch_calls = 0

    def getmaxyx(self):
        return self.size

    def erase(self):
        self.rows = {}

    def refresh(self):
        pass

    def keypad(self, _flag):
        pass

    def nodelay(self, flag):
        self._nodelay = flag

    def addstr(self, y, x, text, attr=0):  # noqa: ARG002 — signature must match curses
        if self.fail_addstr:
            raise curses.error("addwstr() returned ERR")
        self.rows.setdefault(y, []).append(str(text))

    def getch(self):
        self.getch_calls += 1
        if self.keys:
            return self.keys.pop(0)
        return -1 if self._nodelay else ord("q")

    def text(self) -> str:
        return "\n".join(" ".join(v) for _, v in sorted(self.rows.items()))


@pytest.fixture
def curses_stub(monkeypatch):
    monkeypatch.setattr(curses, "curs_set", lambda *_a: None, raising=False)
    monkeypatch.setattr(curses, "start_color", lambda: None, raising=False)
    monkeypatch.setattr(curses, "use_default_colors", lambda: None, raising=False)
    monkeypatch.setattr(curses, "init_pair", lambda *_a: None, raising=False)
    monkeypatch.setattr(curses, "color_pair", lambda i: i, raising=False)
    monkeypatch.setattr(curses, "has_colors", lambda: True, raising=False)
    monkeypatch.setattr(curses, "set_escdelay", lambda *_a: None, raising=False)
    monkeypatch.setattr(curses, "COLORS", 256, raising=False)
    return monkeypatch


# --------------------------------------------------------------------------- data


def _f(cat, detail, loc, conf="high", eco=""):
    return {"category": cat, "detail": detail, "location": loc, "confidence": conf, "ecosystem": eco}


def _findings():
    return [
        _f("quantum-vulnerable", "RSA-2048 key", "src/app.py:10"),
        _f("quantum-vulnerable", "ECDSA P-256 signature", "src/sig.py:4"),
        _f("quantum-vulnerable", "Diffie-Hellman key exchange", "src/dh.py:2"),
        _f("quantum-weakened", "SHA-1 digest", "src/hash.py:5"),
        _f("quantum-safe", "ML-KEM-768", "src/pq.py:7"),
    ]


def _model(attestation=None):
    return tui.build_model(_findings(), attestation)


def _estate(n=8):
    return tui.build_estate_model([(f"repo-{i:02d}", f"/r/{i}", _findings()[: 1 + i % 3]) for i in range(n)])


# --------------------------------------------------------------------------- _family


@pytest.mark.parametrize(
    ("name", "family"),
    [("SLH-DSA-SHA2-128s", "SLH-DSA"), ("SPHINCS+", "SLH-DSA"), ("Falcon-512", "SLH-DSA"),
     ("FN-DSA", "SLH-DSA"), ("Blowfish/CBC mode", "Blowfish"), ("Unknown", "Unknown"),
     ("", ""), ("   ", "   "), ("RSA-4096", "RSA"), ("X25519", "ECC"), ("AES-128", "Symmetric")],
)
def test_family_classification_and_fallback(name, family):
    assert tui._family(name) == family


# --------------------------------------------------------------------------- curses.error swallowing


def test_init_palette_survives_init_pair_error(curses_stub):
    def bad_pair(*_a):
        raise curses.error("init_pair() returned ERR")
    curses_stub.setattr(curses, "init_pair", bad_pair)
    assert tui._init_palette() is True  # palette pairs are best-effort


def test_draw_loading_swallows_addstr_errors(curses_stub):
    scr = FakeScr(size=(40, 120), fail_addstr=True)
    tui._draw_loading(scr, 3, "subject")  # must not raise
    small = FakeScr(size=(8, 30), fail_addstr=True)
    tui._draw_loading(small, 3, "subject")


def test_ui_put_swallows_addstr_error_and_clips(curses_stub):
    ui = tui._UI(FakeScr(size=(10, 20), fail_addstr=True), _model(), "s", _model)
    ui._put(1, 1, "x" * 50)            # curses.error swallowed
    ui.scr.fail_addstr = False
    ui._put(1, 5, "y" * 50)
    assert ui.scr.rows[1] == ["y" * 14]  # clipped to maxx - x - 1
    for y, x in ((-1, 0), (10, 0), (0, -1), (0, 20)):
        ui._put(y, x, "offscreen")
    assert set(ui.scr.rows) == {1}


def test_ui_draw_all_views_with_failing_addstr(curses_stub):
    ui = tui._UI(FakeScr(fail_addstr=True), _model(), "s", _model)
    ui.has_color = True
    for v in (0, 1, 2):
        ui.view = v
        ui._draw()


@pytest.mark.parametrize("mode", ["missing", "error"])
def test_ui_run_without_set_escdelay(curses_stub, mode):
    if mode == "missing":
        curses_stub.delattr(curses, "set_escdelay", raising=False)
    else:
        def bad(*_a):
            raise curses.error("set_escdelay")
        curses_stub.setattr(curses, "set_escdelay", bad)
    ui = tui._UI(FakeScr(keys=[ord("q")]), _model(), "s", _model)
    ui.run()
    assert ui.scr.getch_calls == 1


# --------------------------------------------------------------------------- defensive no-model guards


def test_no_model_guards_draw_nothing(curses_stub):
    ui = tui._UI(FakeScr(), _estate(), "estate", _estate)
    assert ui.model is None
    assert ui._exposure_rows() == []
    ui._chrome(120)
    ui._exposure(40, 120)
    ui._migration(40, 120)
    ui._evidence(40, 120)
    ui._overlay(40, 120)  # detail is None
    assert ui.scr.rows == {}


def test_move_is_noop_outside_exposure_view(curses_stub):
    ui = tui._UI(FakeScr(), _model(), "s", _model)
    ui.view = 1
    ui._move(1)
    assert ui.sel == 0
    ui.view = 0
    ui._move(1)
    assert ui.sel == 1
    ui._move(99)
    assert ui.sel == len(ui._exposure_rows()) - 1
    ui._move(-99)
    assert ui.sel == 0


# --------------------------------------------------------------------------- scrolling / clipping


def test_estate_scorecard_scrolls_selection_into_view(curses_stub):
    ui = tui._UI(FakeScr(size=(10, 80)), _estate(8), "estate", _estate)
    ui.has_color = True
    height = 10 - 5 - 2
    ui.rsel = 6
    ui._draw()
    assert ui.top == 6 - height + 1       # scrolled down to keep rsel visible
    assert "repo-" in ui.scr.text()
    ui.rsel = 1
    ui._draw()
    assert ui.top == 1                    # scrolled back up


def test_exposure_scrolls_up_when_selection_above_top(curses_stub):
    ui = tui._UI(FakeScr(size=(40, 120)), _model(), "s", _model)
    ui.has_color = True
    ui.sel, ui.top = 0, 2
    ui._draw()
    assert ui.top == 0
    assert "RSA" in ui.scr.text()


def test_migration_column_clipped_on_short_terminal(curses_stub):
    ui = tui._UI(FakeScr(size=(11, 120)), _model(), "s", _model)
    ui.has_color = True
    ui.view = 1
    ui._draw()
    # row 7 = VULNERABLE header, row 8 = first asset, row 9 (= maxy-2) cut off
    assert ui.scr.rows[7][0].startswith("VULNERABLE (3)")
    assert 8 in ui.scr.rows and 9 not in ui.scr.rows


# --------------------------------------------------------------------------- evidence / wrap


def test_evidence_wraps_long_criterion(curses_stub):
    crit = " ".join(["no shor-breakable public-key cryptography in the scanned scope"] * 3)
    att = {"quantum_ready": False, "subject": {}, "coverage": {}, "summary": {"quantum_vulnerable": 3},
           "signer": {}, "controls": [], "readiness_criterion": crit}
    ui = tui._UI(FakeScr(size=(40, 70)), _model(att), "s", _model)
    ui.has_color = True
    ui.view = 2
    ui._draw()
    crit_rows = [y for y, v in ui.scr.rows.items() if any("scope" in s or "shor-breakable" in s for s in v)
                 and y > 7]
    assert len(crit_rows) >= 3           # wrapped over several lines
    width = 70 - 27
    for y in crit_rows:
        for s in ui.scr.rows[y]:
            if s != "CRITERION":
                assert len(s) <= width
    assert "NOT QUANTUM-READY — 3 SHOR-BREAKABLE" in ui.scr.text()


def test_wrap_single_line_and_empty(curses_stub):
    ui = tui._UI(FakeScr(), _model(), "s", _model)
    ui._wrap(3, 2, 40, "short text")
    assert ui.scr.rows[3] == ["short text"]
    ui._wrap(5, 2, 40, "")
    assert 5 not in ui.scr.rows


# --------------------------------------------------------------------------- overlay caveat line


def test_overlay_shows_mitigation_caveat(curses_stub):
    ui = tui._UI(FakeScr(size=(60, 120)), _model(), "s", _model)
    ui.has_color = True
    sha = next(a for a in ui.model["exposure"] if a["family"] == "Hash")
    ui.detail = sha
    ui._draw()
    text = ui.scr.text()
    assert "REMEDIATION — SHA-1" in text
    assert "(Weakened/broken, not Shor-breakable" in text
    assert "LIBRARY · python" in text


# --------------------------------------------------------------------------- run()


def test_run_animates_until_scan_done_and_tolerates_env_errors(curses_stub, monkeypatch):
    def bad_locale(*_a):
        raise locale.Error("unsupported locale setting")
    monkeypatch.setattr(locale, "setlocale", bad_locale)

    calls = {"n": 0}

    def curs_set(*_a):
        calls["n"] += 1
        if calls["n"] == 1:  # the scanning screen's curs_set — must be swallowed
            raise curses.error("curs_set() returned ERR")
    curses_stub.setattr(curses, "curs_set", curs_set)

    frames = {"n": 0}
    real_draw = tui._draw_loading

    def counting_draw(*a):
        frames["n"] += 1
        real_draw(*a)
    monkeypatch.setattr(tui, "_draw_loading", counting_draw)

    def slow_scan():
        time.sleep(0.5)
        return _model()

    scr = FakeScr()  # nodelay getch -> -1 while scanning; blocking getch -> 'q' in the UI
    monkeypatch.setattr(curses, "wrapper", lambda fn: fn(scr), raising=False)
    assert tui.run(slow_scan, "src") == 0
    assert frames["n"] >= 2                 # the animation loop actually iterated
    assert calls["n"] == 2                  # scanning screen + UI both called curs_set
    assert "EXPOSURE" in scr.text()         # the UI rendered the finished scan
