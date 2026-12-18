"""The source of the dashboard as one text, for the tests that check its wording.

The page is split into modules, so a required or a forbidden string can be in any of them. These
tests read all of web/*.js and web/*.html together."""
from pathlib import Path

WEB = Path(__file__).resolve().parents[1] / "src" / "asclepius" / "web"


def web_files() -> list[Path]:
    return sorted([*WEB.glob("*.js"), *WEB.glob("*.html")])


def web_source(exclude: tuple[str, ...] = ()) -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in web_files() if p.name not in exclude)
