"""Generic process helpers (debug logging and real-binary resolution)."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path


def debug(message: str) -> None:
    if os.environ.get("COLOPHON_DEBUG") == "1":
        sys.stderr.write(f"colo: {message}\n")


def find_real_binary(name: str, *, exclude_dir: str | None = None) -> str | None:
    """Resolve `name` on PATH while skipping `exclude_dir` (the shim directory)."""
    raw_path = os.environ.get("PATH", "")
    exclude_resolved = Path(exclude_dir).resolve() if exclude_dir else None

    filtered: list[str] = []
    for entry in raw_path.split(os.pathsep):
        if not entry:
            continue
        if exclude_resolved is not None:
            try:
                if Path(entry).resolve() == exclude_resolved:
                    continue
            except OSError:
                pass
        filtered.append(entry)

    return shutil.which(name, path=os.pathsep.join(filtered))
