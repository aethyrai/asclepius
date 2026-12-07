"""The look of the dashboard: the validated palette, local fonts with their licence, no inline style.

The palette was checked for contrast and colour-vision separation (design 6.1). The fonts ship
unchanged, with their source and hash recorded. The page has no inline style, so the
Content-Security-Policy can refuse inline style."""
import hashlib
import re
from pathlib import Path

from _web import WEB, web_files

from asclepius import cli

ROOT = Path(__file__).resolve().parents[2]
PALETTE = {
    "--base": "#0F1B20", "--panel": "#172830", "--line": "#24404A", "--text": "#E3ECE9",
    "--text-2": "#9DB3B0", "--accent": "#9ED6C6", "--shor": "#DD4F6E", "--shor-text": "#EE7A90",
    "--grover": "#C0952C", "--safe": "#4FA3D6", "--dep": "#7C939A",
}
FONTS = {
    "AtkinsonHyperlegibleNext-Variable.woff2":
        "abde1ad5cf78b9ac575ef90d991f2e9101eb0b3b6668bde9a00e2e1e27d99afd",
    "AtkinsonHyperlegibleMono-Variable.woff2":
        "4cf41c5cacdb2e98311929f3a482e95b2299ca34e6f389e8968a9075e355d58a",
}
# OFL.txt: the copyright line of each font, then the one licence text
OFL_SHA256 = "56fadcb6ec7da835b807b8643bcaa16cb823865b2be00c671f949ffce665bb8d"
HEX = re.compile(r"#[0-9a-fA-F]{6}\b|#[0-9a-fA-F]{3}\b")


def _css(name: str) -> str:
    return (WEB / name).read_text(encoding="utf-8")


def test_tokens_are_the_validated_palette():
    tokens = _css("tokens.css")
    for name, value in PALETTE.items():
        assert re.search(rf"{re.escape(name)}\s*:\s*{value}\s*;", tokens, re.IGNORECASE), name


def test_no_colour_literal_outside_tokens_css():
    others = [p for p in [*WEB.glob("*.css"), *web_files()] if p.name != "tokens.css"]
    for p in others:
        text = p.read_text(encoding="utf-8")
        if p.name == "sample-data.js":
            continue   # data, not style
        assert not HEX.findall(text), (p.name, HEX.findall(text)[:5])


def test_no_inline_style_left():
    assert "<style" not in (WEB / "index.html").read_text(encoding="utf-8")
    for p in web_files():
        text = p.read_text(encoding="utf-8")
        assert "style:" not in text and 'setAttribute("style"' not in text and " style=" not in text, p.name


def test_csp_refuses_inline_style():
    assert "style-src 'self';" in cli.WEB_CSP and "unsafe-inline" not in cli.WEB_CSP


def test_fonts_are_local_unchanged_and_licensed():
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
    ofl = (WEB / "OFL.txt").read_text(encoding="utf-8")
    assert "SIL Open Font License, Version 1.1" in ofl
    assert hashlib.sha256((WEB / "OFL.txt").read_bytes()).hexdigest() == OFL_SHA256 and OFL_SHA256 in notice
    for name, digest in FONTS.items():
        data = (WEB / name).read_bytes()
        assert data[:4] == b"wOF2" and hashlib.sha256(data).hexdigest() == digest, name
        assert name in notice and digest in notice
        assert name in cli.WEB_RUNTIME
    assert "OFL.txt" in cli.WEB_RUNTIME
    fonts_css = _css("fonts.css")
    for url in re.findall(r"url\(([^)]*)\)", fonts_css):
        assert url.strip("\"'") in FONTS, url   # relative, local, one of the shipped files


def test_no_text_below_12px():
    for p in WEB.glob("*.css"):
        for size in re.findall(r"font-size\s*:\s*([0-9.]+)px", p.read_text(encoding="utf-8")):
            assert float(size) >= 12, (p.name, size)


def test_font_licence_travels_with_the_package():
    for f in ("pyproject.toml", "python/pyproject.toml"):
        text = (ROOT / f).read_text(encoding="utf-8")
        assert "OFL.txt" in text, f
    build = (ROOT / "scripts" / "build-binary.sh").read_text(encoding="utf-8")
    assert "atkinson-hyperlegible-OFL.txt" in build
    assert "atkinson-hyperlegible-OFL" in (ROOT / ".github" / "workflows" / "release.yml").read_text()


def _sheets_in_load_order() -> list[str]:
    html = (WEB / "index.html").read_text(encoding="utf-8")
    return re.findall(r'<link rel="stylesheet" href="([^"]+)">', html)


def test_responsive_rules_come_after_every_base_rule():
    """A media rule and a later base rule of the same specificity: the later one wins at every width,
    and the narrow layout never applies. So every @media block is in the last sheet, after its last
    base rule."""
    sheets = _sheets_in_load_order()
    for name in sheets[:-1]:
        assert "@media (max-width" not in _css(name), f"{name}: a width rule before the last sheet"
    last = _css(sheets[-1])
    first_media = last.find("@media (max-width")
    assert first_media > 0, "the last sheet has the width rules"
    tail = last[first_media:]
    # after the first width block, only media blocks and comments
    outside_media = re.sub(r"@media[^{]*\{(?:[^{}]*\{[^{}]*\})*[^{}]*\}", "", tail)
    assert not re.search(r"^[.#a-zA-Z][^{@]*\{", outside_media, re.M), "a base rule after the width rules"
