"""Read-only folder listing for the dashboard's "Browse…" folder picker (FX-095, ADR-026).

Browsers never reveal a real filesystem path to a page, so the local server lists folders
itself. Only directory *names* are returned: no file names, sizes or contents.
"""

from __future__ import annotations

import logging
import os
import string
import sys
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)

MAX_ENTRIES = 500


@dataclass(frozen=True)
class FolderListing:
    path: Path
    parent: Path | None
    dirs: list[Path] = field(default_factory=list)
    roots: list[Path] = field(default_factory=list)
    truncated: bool = False
    error: str | None = None


def filesystem_roots() -> list[Path]:
    """Drive roots on Windows (C:\\, D:\\ …), `/` elsewhere."""
    if sys.platform != "win32":
        return [Path("/")]
    listdrives = getattr(os, "listdrives", None)  # Python 3.12+
    if listdrives is not None:
        try:
            return [Path(d) for d in listdrives()]
        except OSError:
            logger.debug("os.listdrives failed", exc_info=True)
    return [Path(f"{c}:\\") for c in string.ascii_uppercase if os.path.isdir(f"{c}:\\")]


def _start_dir(raw: str) -> tuple[Path, str | None]:
    """Turn user input into an existing absolute directory (nearest existing parent)."""
    text = raw.strip().strip('"')
    if not text:
        return Path.home(), None
    candidate = Path(text).expanduser()
    if not candidate.is_absolute():
        return Path.home(), "Enter an absolute path; showing your home folder instead."
    candidate = Path(os.path.abspath(candidate))
    probe = candidate
    while not probe.is_dir():
        if probe.parent == probe:
            return Path.home(), "That folder does not exist; showing your home folder instead."
        probe = probe.parent
    note = None if probe == candidate else "That folder does not exist; showing its nearest parent."
    return probe, note


def _hidden(entry: os.DirEntry[str]) -> bool:
    if entry.name.startswith((".", "$")):
        return True
    if sys.platform == "win32":
        try:
            attrs = getattr(entry.stat(follow_symlinks=False), "st_file_attributes", 0)
        except OSError:
            return True
        return bool(attrs & 0x2 or attrs & 0x4)  # FILE_ATTRIBUTE_HIDDEN | _SYSTEM
    return False


def list_folders(raw: str, *, limit: int = MAX_ENTRIES) -> FolderListing:
    """List the sub-folders of `raw` (or of the nearest existing parent / home)."""
    path, note = _start_dir(raw)
    parent = path.parent if path.parent != path else None
    roots = filesystem_roots()
    dirs: list[Path] = []
    truncated = False
    try:
        with os.scandir(path) as it:
            for entry in it:
                try:
                    if not entry.is_dir() or _hidden(entry):
                        continue
                except OSError:
                    continue
                dirs.append(Path(entry.path))
    except OSError as exc:
        logger.info("cannot list %s: %s", path, exc)
        return FolderListing(path, parent, [], roots, False, "Cannot open this folder.")
    dirs.sort(key=lambda p: p.name.casefold())
    if len(dirs) > limit:
        dirs, truncated = dirs[:limit], True
    return FolderListing(path, parent, dirs, roots, truncated, note)


def is_folder(raw: str) -> Path | None:
    """The absolute directory for `raw`, or None."""
    text = raw.strip().strip('"')
    if not text:
        return None
    candidate = Path(text).expanduser()
    if not candidate.is_absolute() or not candidate.is_dir():
        return None
    return Path(os.path.abspath(candidate))
