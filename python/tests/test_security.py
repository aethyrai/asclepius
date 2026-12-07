"""Guard rails: asclepius must not be exploitable by a hostile pack or filesystem."""

import pytest

from asclepius import cli, engine, packs, report
from asclepius.packs import Pack


def _pack(**kw) -> Pack:
    base = dict(id="t", name="t")
    base.update(kw)
    return Pack(**base)  # type: ignore[arg-type]


def test_load_pack_rejects_oversize(tmp_path, monkeypatch):
    monkeypatch.setattr(packs, "_MAX_PACK_BYTES", 10)
    big = tmp_path / "p.yaml"
    big.write_text("id: x\nname: this-is-clearly-more-than-ten-bytes\n")
    with pytest.raises(packs.PackError):
        packs.load_pack(big)


def test_read_text_capped_respects_limit_and_regular_files(tmp_path, monkeypatch):
    monkeypatch.setattr(engine, "_MAX_READ_BYTES", 5)
    big = tmp_path / "big.txt"
    big.write_text("0123456789")
    assert engine._read_text_capped(str(big)) is None  # over cap
    small = tmp_path / "s.txt"
    small.write_text("ok")
    assert engine._read_text_capped(str(small)) == "ok"
    assert engine._read_text_capped(str(tmp_path / "missing")) is None


def test_output_strips_terminal_escapes(capsys):
    assert report._clean("a\x1b[31mb\x07c\x00") == "a?[31mb?c?"
    f = engine.Finding("codebase", "quantum-vulnerable", "RSA\x1b]0;evil", "/tmp/\x1b]0;evil.py:1")
    cli._print_pq_text(_pack(), [f], ".")
    out = capsys.readouterr().out
    assert "RSA" in out and "\x1b" not in out
