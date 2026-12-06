"""Watch mode: re-run a quick scan when project files change. Task: FX-075.

`flawx watch [PATH]` (ADR-020) polls file modification times (standard library only, no file-
system-event dependency) every `interval` seconds, skipping `code.exclude` folders. After a change
it waits until the tree has been quiet for one more interval (debounce: an editor saving several
files triggers one scan), then runs the scan and reports what changed against the previous run:
findings that appeared and findings that disappeared (by fingerprint).

Code-only by default (URL targets from flawx.yml are not scanned on every save), quick profile,
nothing saved to the scan history.
"""

from __future__ import annotations

import fnmatch
import os
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from flawx.models import Finding, FindingStatus, Scan

Snapshot = dict[str, float]
MAX_FILES = 50_000


def snapshot(root: Path, exclude: Sequence[str] = ()) -> Snapshot:
    """`relative path -> mtime` of every file under `root` (excluded folders pruned)."""
    patterns = [p.strip("/\\") for p in exclude]
    files: Snapshot = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not any(fnmatch.fnmatch(d, p) for p in patterns)]
        for name in filenames:
            path = Path(dirpath) / name
            try:
                files[path.relative_to(root).as_posix()] = path.stat().st_mtime
            except OSError:
                continue
            if len(files) >= MAX_FILES:
                return files
    return files


def changed_files(before: Snapshot, after: Snapshot) -> list[str]:
    keys = set(before) | set(after)
    return sorted(k for k in keys if before.get(k) != after.get(k))


@dataclass
class Delta:
    appeared: list[Finding] = field(default_factory=list)
    resolved: list[Finding] = field(default_factory=list)


def _active(scan: Scan) -> dict[str, Finding]:
    return {
        f.fingerprint: f
        for f in scan.findings
        if f.status in (FindingStatus.NEW, FindingStatus.EXISTING)
    }


def diff(previous: Scan | None, current: Scan) -> Delta:
    now = _active(current)
    if previous is None:
        return Delta(appeared=list(now.values()))
    before = _active(previous)
    return Delta(
        appeared=[f for k, f in now.items() if k not in before],
        resolved=[f for k, f in before.items() if k not in now],
    )


def watch(
    root: Path,
    exclude: Sequence[str],
    scan: Callable[[], Scan],
    report: Callable[[list[str], Scan, Delta], None],
    *,
    interval: float = 2.0,
    sleep: Callable[[float], None] = time.sleep,
    take_snapshot: Callable[[Path, Sequence[str]], Snapshot] = snapshot,
    max_scans: int | None = None,
    stop_event: threading.Event | None = None,
) -> int:
    """Scan once, then after every (debounced) change. Returns the number of scans run.

    Runs until interrupted (Ctrl+C in the CLI), `stop_event` is set, or `max_scans` (tests).
    """

    def stopped() -> bool:
        return stop_event is not None and stop_event.is_set()

    def wait_interval() -> bool:
        if stop_event is not None:
            return stop_event.wait(interval)
        sleep(interval)
        return False

    if stopped():
        return 0
    state = take_snapshot(root, exclude)
    previous = scan()
    report([], previous, diff(None, previous))
    scans = 1
    while (max_scans is None or scans < max_scans) and not stopped():
        if wait_interval():
            break
        current = take_snapshot(root, exclude)
        changes = changed_files(state, current)
        if not changes:
            continue
        while not stopped():  # debounce: wait until nothing changed during one interval
            if wait_interval():
                break
            settled = take_snapshot(root, exclude)
            more = changed_files(current, settled)
            if not more:
                break
            changes = sorted(set(changes) | set(more))
            current = settled
        if stopped():
            break
        state = current
        result = scan()
        report(changes, result, diff(previous, result))
        previous = result
        scans += 1
    return scans
