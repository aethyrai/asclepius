"""Rendering + interaction tests for the curses TUI (`asclepius.tui`).

The curses rendering needs a terminal, so it can't run under a bare pytest process. Instead of a
real PTY (whose subprocess coverage wouldn't be traced), we drive the UI *in-process* against a
fake `stdscr` and stub the handful of `curses` module calls that require `initscr()`
(`curs_set`/`start_color`/`color_pair`/…). This exercises the real draw + key-handling code paths
deterministically. The pure model builders (`build_model`, `build_estate_model`) are covered in
`test_tui.py`; here we cover the `_UI` class, `_draw_loading`, `_init_palette`, and `run()`.
"""

from __future__ import annotations

import curses

import pytest

from asclepius import tui

# --------------------------------------------------------------------------- fakes


class FakeScr:
    """Minimal curses-window stand-in. `keys` is a scripted getch() queue.

    getch() pops the next scripted key; when the queue is empty it returns -1 in nodelay mode
    (so the scanning-screen animation keeps looping without consuming UI keys) and `q` otherwise
    (so any interaction loop terminates instead of hanging).
    """

    def __init__(self, keys=(), size=(40, 120)):
        self.keys = list(keys)
        self.size = size
        self._nodelay = False
        self.writes: list[str] = []

    def getmaxyx(self):
        return self.size

    def erase(self):
        pass

    def refresh(self):
        pass

    def keypad(self, _flag):
        pass

    def nodelay(self, flag):
        self._nodelay = flag

    def addstr(self, y, x, text, attr=0):  # noqa: ARG002 — signature must match curses
        self.writes.append(str(text))

    def getch(self):
        if self.keys:
            return self.keys.pop(0)
        return -1 if self._nodelay else ord("q")


@pytest.fixture
def curses_stub(monkeypatch):
    """Stub the curses calls that need a live terminal so draw/color code runs off-screen."""
    monkeypatch.setattr(curses, "curs_set", lambda *_a: None, raising=False)
    monkeypatch.setattr(curses, "start_color", lambda: None, raising=False)
    monkeypatch.setattr(curses, "use_default_colors", lambda: None, raising=False)
    monkeypatch.setattr(curses, "init_pair", lambda *_a: None, raising=False)
    monkeypatch.setattr(curses, "color_pair", lambda i: i, raising=False)
    monkeypatch.setattr(curses, "has_colors", lambda: True, raising=False)
    monkeypatch.setattr(curses, "COLORS", 256, raising=False)
    return monkeypatch


# --------------------------------------------------------------------------- data


def _findings():
    return [
        {"category": "quantum-vulnerable", "detail": "RSA-2048 key", "ecosystem": "",
         "location": "src/app.py:10", "confidence": "high"},
        {"category": "quantum-vulnerable", "detail": "RSA-2048 key", "ecosystem": "",
         "location": "docs/readme.md:3", "confidence": "low"},  # doc mention -> non-actionable
        {"category": "quantum-weakened", "detail": "SHA-1 digest", "ecosystem": "",
         "location": "src/hash.py:5", "confidence": "high"},
        {"category": "quantum-safe", "detail": "ML-KEM-768", "ecosystem": "",
         "location": "src/pq.py:7", "confidence": "high"},
        {"category": "quantum-dependency", "detail": "cryptography (RSA)", "ecosystem": "pypi",
         "location": "requirements.txt:1", "confidence": "high"},
    ]


def _attestation(ready=False, signed=True):
    return {
        "quantum_ready": ready,
        "subject": {"content_digest": "abc123", "files_scanned": 42, "digest_truncated": True},
        "coverage": {"excluded_dirs": ["node_modules", ".git"], "max_depth": 8,
                     "archives_unexamined": 2, "scans": ["source", "deps", "certs"]},
        "summary": {"quantum_vulnerable": 1},
        "signer": {"algorithm": "ML-DSA-65", "key_id": "deadbeef"} if signed else {},
        "controls": [{"framework": "NIST SP 800-53", "revision": "r5", "control": "SC-13",
                      "statement": "Cryptographic Protection"}],
        "controls_note": "A cryptographic inventory is EVIDENCE for these controls.",
        "readiness_criterion": "no shor-breakable public-key cryptography in the scanned scope",
    }


def _model(**kw):
    return tui.build_model(_findings(), _attestation(**kw))


def _estate_model():
    repos = [
        ("alpha", "/repos/alpha", _findings()),
        ("bravo", "/repos/bravo", [_findings()[3]]),  # only a safe finding
        ("charlie", "/repos/charlie", []),
    ]
    return tui.build_estate_model(repos)


# --------------------------------------------------------------------------- _init_palette / loading


def test_init_palette_success_256_and_8(curses_stub):
    assert tui._init_palette() is True
    curses_stub.setattr(curses, "COLORS", 8, raising=False)
    assert tui._init_palette() is True


def test_init_palette_returns_false_without_terminal(monkeypatch):
    def boom():
        raise curses.error("must call initscr() first")
    monkeypatch.setattr(curses, "start_color", boom, raising=False)
    assert tui._init_palette() is False


@pytest.mark.parametrize("size", [(40, 120), (10, 40), (16, 46)])
def test_draw_loading_frames(curses_stub, size):
    scr = FakeScr(size=size)
    for frame in range(0, 30, 3):
        tui._draw_loading(scr, frame, "scanning /srv/app")
    assert scr.writes  # something was drawn


def test_draw_loading_without_colors(monkeypatch):
    monkeypatch.setattr(curses, "has_colors", lambda: True, raising=False)
    monkeypatch.setattr(curses, "color_pair", lambda i: 0, raising=False)
    scr = FakeScr(size=(40, 120))
    tui._draw_loading(scr, 5, "subject")
    # exercise the has_colors() -> curses.error swallow branch too
    monkeypatch.setattr(curses, "has_colors", lambda: (_ for _ in ()).throw(curses.error()), raising=False)
    tui._draw_loading(scr, 6, "subject")


# --------------------------------------------------------------------------- single-repo draws


@pytest.mark.parametrize("view", [0, 1, 2])
def test_ui_draw_each_view(curses_stub, view):
    ui = tui._UI(FakeScr(), _model(), "src", lambda: _model())
    ui.has_color = True
    ui.view = view
    ui._draw()
    assert ui.scr.writes


def test_ui_exposure_show_all_and_empty(curses_stub):
    ui = tui._UI(FakeScr(), _model(), "src", lambda: _model())
    ui.has_color = True
    ui.show_all = True
    ui._draw()  # ALL occurrences incl. mentions
    # empty model -> "no at-risk cryptography" branch
    empty = tui.build_model([], None)
    ui2 = tui._UI(FakeScr(), empty, "src", lambda: empty)
    ui2.has_color = True
    for v in (0, 1, 2):
        ui2.view = v
        ui2._draw()


def test_ui_evidence_variants(curses_stub):
    # ready + unsigned attestation
    ui = tui._UI(FakeScr(), _model(ready=True, signed=False), "src", lambda: _model())
    ui.has_color = True
    ui.view = 2
    ui._draw()
    # no attestation at all
    m = tui.build_model(_findings(), None)
    ui2 = tui._UI(FakeScr(), m, "src", lambda: m)
    ui2.has_color = True
    ui2.view = 2
    ui2._draw()


def test_ui_overlay_with_and_without_mitigation(curses_stub):
    ui = tui._UI(FakeScr(size=(40, 120)), _model(), "src", lambda: _model())
    ui.has_color = True
    rows = ui._exposure_rows()
    assert rows
    ui.detail = rows[0]           # RSA -> known mitigation (MIGRATE TO / LIBRARY / STEPS / snippet)
    ui.detail_scroll = 2
    ui._draw()
    # an asset with no known mitigation -> the "→ recommendation" fallback branch
    unknown = dict(rows[0])
    unknown["name"] = "ZZZ-unknown-primitive"
    unknown["detail"] = "ZZZ-unknown-primitive — use something modern"
    ui.detail = unknown
    ui._overlay(*ui.scr.getmaxyx())


def test_ui_draw_tiny_terminal(curses_stub):
    # very small screen exercises the bounds-clipping / early-break paths in every view
    for v in (0, 1, 2):
        ui = tui._UI(FakeScr(size=(6, 20)), _model(), "s", lambda: _model())
        ui.has_color = True
        ui.view = v
        ui._draw()


# --------------------------------------------------------------------------- interaction (_UI.run)


def test_ui_run_navigates_all_branches(curses_stub):
    model = _model()
    ui = tui._UI(FakeScr(), model, "src", lambda: _model())
    keys = [
        ord("\t"), curses.KEY_RIGHT, ord("l"), curses.KEY_LEFT, ord("h"),
        ord("1"), ord("2"), ord("3"), ord("1"),           # number-jump to each view, land on 0
        curses.KEY_DOWN, ord("j"), curses.KEY_UP, ord("k"),  # move
        ord("a"),                                          # toggle show_all
        27, 91, 66,                                        # ESC[B  -> KEY_DOWN (arrow decode)
        27, 79, 65,                                        # ESCOA  -> KEY_UP  (alt arrow decode)
        27, 90, 90,                                        # unknown ESC seq -> bare ESC (no-op)
        ord("1"), 10,                                      # view 0 + Enter -> open detail overlay
        curses.KEY_DOWN, ord("j"), curses.KEY_UP, ord("k"),  # scroll overlay
        ord("x"),                                          # any other key closes overlay
        ord("r"),                                          # re-scan
        ord("q"),                                          # quit
    ]
    ui.scr = FakeScr(keys=keys)
    ui.run()
    assert ui.view in (0, 1, 2)


def test_ui_rescan_error_is_swallowed(curses_stub):
    def boom():
        raise RuntimeError("scan failed")
    ui = tui._UI(FakeScr(), _model(), "src", boom)
    ui.has_color = True
    ui._rescan_now()  # must not raise
    # rescan that returns an estate result swaps the UI into estate mode
    ui2 = tui._UI(FakeScr(), _model(), "src", lambda: _estate_model())
    ui2.has_color = True
    ui2._rescan_now()
    assert ui2.estate is not None and ui2.model is None


# --------------------------------------------------------------------------- estate mode


def test_ui_estate_draw_and_navigation(curses_stub):
    ui = tui._UI(FakeScr(), _estate_model(), "estate", lambda: _estate_model())
    keys = [
        ord("j"), curses.KEY_DOWN, ord("k"), curses.KEY_UP,   # move scorecard selection
        ord("r"),                                             # re-scan (returns estate)
        10,                                                   # Enter -> drill into a repo
        ord("\t"),                                            # navigate within the repo
        ord("b"),                                             # back to the scorecard
        curses.KEY_ENTER, ord("b"),                          # drill + back again
        127,                                                 # backspace also goes back (no-op at top)
        ord("q"),
    ]
    ui.scr = FakeScr(keys=keys)
    ui.run()


def test_ui_estate_empty(curses_stub):
    empty = tui.build_estate_model([])
    ui = tui._UI(FakeScr(), empty, "estate", lambda: empty)
    ui.has_color = True
    ui._draw()                       # "no repositories found"
    ui.scr = FakeScr(keys=[10, ord("q")])  # Enter with no repos is a no-op, then quit
    ui.run()


# --------------------------------------------------------------------------- top-level run()


def test_run_success(curses_stub, monkeypatch):
    scr = FakeScr()  # empty queue: scanning returns -1 (nodelay), UI quits via default 'q'
    monkeypatch.setattr(curses, "wrapper", lambda fn: fn(scr), raising=False)
    rc = tui.run(lambda: _model(), "src")
    assert rc == 0


def test_run_cancelled_during_scan(curses_stub, monkeypatch):
    import time
    scr = FakeScr(keys=[ord("q")])  # q while scanning -> cancel before the UI opens

    def slow_scan():
        time.sleep(0.25)            # keep the scanning screen up long enough to receive the 'q'
        return _model()

    monkeypatch.setattr(curses, "wrapper", lambda fn: fn(scr), raising=False)
    assert tui.run(slow_scan, "src") == 0


def test_run_reraises_scan_error(curses_stub, monkeypatch):
    scr = FakeScr()

    def boom():
        raise ValueError("boom")

    monkeypatch.setattr(curses, "wrapper", lambda fn: fn(scr), raising=False)
    with pytest.raises(ValueError, match="boom"):
        tui.run(boom, "src")


def test_ui_estate_shows_a_failed_scan_as_not_clean(curses_stub):
    model = tui.build_estate_model([("alpha", "/repos/alpha", None), ("bravo", "/repos/bravo", [])])
    scr = FakeScr(keys=[ord("j"), ord("q")])       # move the selection off the failed row, then quit
    ui = tui._UI(scr, model, "estate", lambda: model)
    ui.scr = scr
    ui.run()
    assert any("SCAN FAILED" in w and "NOT clean" in w for w in scr.writes)


def test_ui_evidence_shows_the_controls_note_and_the_revision(curses_stub):
    scr = FakeScr()
    ui = tui._UI(scr, _model(), "src", lambda: _model())
    ui.view = 2
    ui._draw()
    text = "\n".join(scr.writes)
    assert "EVIDENCE for these controls" in text and "r5 SC-13" in text


# --------------------------------------------------------------------------- the signing module
_MODULE = {"name": "Go Cryptographic Module", "version": "v1.26.0", "build": "v1.26.0-cd900eea",
           "certificate": "CMVP #5581", "fips140_enabled": True, "release": True, "program": "asclepius-signer 0.2.0",
           "platform": "linux/amd64"}


def _evidence_text(module) -> str:
    att = _attestation()
    if module is not None:
        att["signer"] = {**att["signer"], "module": module}
    ui = tui._UI(FakeScr(), tui.build_model(_findings(), att), "src", lambda: _model())
    ui.has_color = True
    ui.view = 2
    ui._draw()
    return "\n".join(ui.scr.writes)


def test_ui_evidence_shows_the_module_as_stated(curses_stub):
    text = _evidence_text(_MODULE)
    assert "SIGNING MODULE" in text and "as stated by the file" in text
    assert "Go Cryptographic Module v1.26.0, build v1.26.0-cd900eea, certificate CMVP #5581" in text
    assert "asclepius-signer 0.2.0 on linux/amd64" in text


def test_ui_evidence_development_unknown_and_no_module(curses_stub):
    dev = _evidence_text({**_MODULE, "release": False, "certificate": None})
    assert "development build of the signer" in dev and "CMVP" not in dev
    assert "unknown" in _evidence_text({**_MODULE, "build": "v9"})
    assert "this statement names no signing module" in _evidence_text(None)


def test_ui_module_text_has_no_control_characters(curses_stub):
    text = _evidence_text({**_MODULE, "program": "asclepius-signer\x1b[31m 0.2.0"})
    assert "\x1b" not in text
