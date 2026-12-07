"""Air-gapped single-file binary bootstrap.

When asclepius runs from a source checkout or an installed wheel, its bundled
packs live in a real directory next to ``packs.py`` and everything works against
the filesystem. When it runs from a ``zipapp`` ``.pyz`` (the air-gapped binary),
that same directory lives *inside* the zip, where ``Path(__file__)/data`` is not
a real path — globbing it would silently find **zero** packs, i.e. a false-clean.

To keep the security-sensitive resolution logic in :mod:`asclepius.packs`
unchanged, we extract the bundled data to a real on-disk dir and point resolution
at it via :func:`packs.set_bundled_data_dir`.

Security model for the extraction (a security tool must not become an exploit):

* **No shared/predictable cache.** We extract into a fresh, private per-process
  directory from :func:`tempfile.mkdtemp` (mode ``0o700``, random name). There is
  nothing for a local attacker to pre-create or poison, and concurrent runs never
  share state. The dir is removed at process exit.
* **No symlink following.** Files are written with ``O_CREAT|O_EXCL|O_NOFOLLOW``
  into the freshly-created private dir, so a planted symlink can never be
  followed to clobber a victim file (even when run as root).
* **Bounded.** Per-file size, total-bytes, and file-count caps guard against a
  tampered archive; only an allow-list of data extensions is materialised, all
  non-executable (``0o600``).
* **Fail closed.** If extraction lands zero packs, we raise rather than let the
  scanner run with no indicators.
"""

from __future__ import annotations

import atexit
import os
import tempfile
from importlib.resources import files
from pathlib import Path
from typing import Any

from . import packs

# Only these extensions are ever materialised from the archive — a tampered archive cannot drop a
# .py or a shell script into the dir. Every file is written non-executable (0o600). No signature or
# key ships in the archive: the bundled pack is unsigned, and a trust key comes from the user.
_ALLOWED_SUFFIXES = (".yaml", ".yml", ".json")
_MAX_DATA_FILE_BYTES = 16 * 1024 * 1024  # packs/schema are small; cap a tampered archive
_MAX_TOTAL_BYTES = 64 * 1024 * 1024      # running budget across all extracted files
_MAX_DATA_FILES = 1000                   # bound total entries
# The offline dashboard's static assets (asclepius/web) — served to a local browser, never executed
# by Python. Extracted lazily (only `asc dashboard` needs them) with their own narrow allow-list.
_WEB_SUFFIXES = (".html", ".js", ".json", ".css", ".woff2", ".txt")

# The private per-process data dir, materialised once. Memoised so repeated CLI
# calls in one process don't re-extract.
_extracted_data_dir: Path | None = None
_extracted_web_dir: Path | None = None


def _running_from_real_dir() -> bool:
    """True for source checkouts / wheels, where the data dir is a real path on disk.

    Inside a zipapp ``.pyz`` this is False: ``__file__`` points inside the zip, so
    ``.../data`` is not a real directory.
    """
    return (Path(__file__).resolve().parent / "data").is_dir()


def _safe_name(name: str, suffixes: tuple[str, ...] = _ALLOWED_SUFFIXES) -> bool:
    """Reject anything that isn't a plain, allow-listed filename (no separators/traversal)."""
    if not name or name in (".", "..") or "/" in name or "\\" in name or "\x00" in name:
        return False
    return name.endswith(suffixes)


def _write_file_nofollow(path: Path, data: bytes) -> None:
    """Write ``data`` to a NEW file, never following or clobbering a symlink/existing file."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


def _copy_tree(src: Any, dest: Path, budget: dict[str, int],
               suffixes: tuple[str, ...] = _ALLOWED_SUFFIXES, recurse: bool = True) -> None:
    """Copy allow-listed files from a Traversable (zip or dir) into ``dest`` (one level deep).
    With ``recurse=False`` a sub-directory is not copied: the web files are one flat directory.

    ``dest`` is always a dir we just created with mode 0o700, so writes land in a
    private location an attacker cannot pre-seed.
    """
    for entry in sorted(src.iterdir(), key=lambda e: e.name):
        name = entry.name
        if entry.is_dir():
            if not recurse or name in (".", "..") or "/" in name or "\\" in name or "\x00" in name:
                continue
            sub = dest / name
            os.mkdir(sub, 0o700)
            _copy_tree(entry, sub, budget, suffixes)
            continue
        if not _safe_name(name, suffixes):
            continue
        budget["files"] -= 1
        if budget["files"] < 0:
            raise RuntimeError("bundled data has too many files (possible tampering)")
        data = entry.read_bytes()
        if len(data) > _MAX_DATA_FILE_BYTES:
            raise RuntimeError(f"bundled data file too large: {name}")
        budget["bytes"] -= len(data)
        if budget["bytes"] < 0:
            raise RuntimeError("bundled data exceeds total size budget (possible tampering)")
        _write_file_nofollow(dest / name, data)


def extract_bundled_data() -> Path:
    """Extract the bundled ``data/`` tree into a fresh private dir; return that dir.

    Memoised per process. Fails closed if no packs are extracted.
    """
    global _extracted_data_dir
    if _extracted_data_dir is not None:
        return _extracted_data_dir
    parent = Path(tempfile.mkdtemp(prefix="asclepius-"))  # 0o700, unique, owned by us
    atexit.register(_cleanup, parent)
    data_dir = parent / "data"
    os.mkdir(data_dir, 0o700)
    _copy_tree(files("asclepius") / "data", data_dir, {"files": _MAX_DATA_FILES, "bytes": _MAX_TOTAL_BYTES})
    if not any((data_dir / "packs").glob("*.yaml")):
        raise RuntimeError("no packs were extracted from the bundled archive (corrupt binary?)")
    _extracted_data_dir = data_dir
    return data_dir


def extract_web_assets() -> Path:
    """Extract the dashboard's static assets (``asclepius/web``) into a fresh private dir; return it.

    Needed only when running from the ``.pyz``, where ``Path(__file__)/web`` is inside the zip.
    Memoised per process; same no-follow / size / count guards as the data extraction. Fails closed
    if the page itself is missing rather than serving a broken dashboard.
    """
    global _extracted_web_dir
    if _extracted_web_dir is not None:
        return _extracted_web_dir
    parent = Path(tempfile.mkdtemp(prefix="asclepius-web-"))  # 0o700, unique, owned by us
    atexit.register(_cleanup, parent)
    web_dir = parent / "web"
    os.mkdir(web_dir, 0o700)
    _copy_tree(files("asclepius") / "web", web_dir, {"files": _MAX_DATA_FILES, "bytes": _MAX_TOTAL_BYTES},
               _WEB_SUFFIXES, recurse=False)
    if not (web_dir / "index.html").is_file():
        raise RuntimeError("the dashboard assets were not found in the bundled archive (corrupt binary?)")
    _extracted_web_dir = web_dir
    return web_dir


def _cleanup(path: Path) -> None:
    import shutil

    shutil.rmtree(path, ignore_errors=True)


def ensure_bundled_data() -> None:
    """If running from the zip binary, extract bundled data and point resolution at it.

    No-op for source checkouts / wheels. Fails closed: if extraction can't land a
    usable pack dir, raise — scanning with an empty pack set would be a silent
    false-clean, which is worse than an error.
    """
    if _running_from_real_dir():
        return
    try:
        packs.set_bundled_data_dir(extract_bundled_data())
    except OSError as exc:  # no writable temp dir, etc.
        raise RuntimeError(
            "could not extract bundled packs to a writable temp dir; "
            "set ASCLEPIUS_PACKS_DIR to a directory of packs and retry"
        ) from exc
