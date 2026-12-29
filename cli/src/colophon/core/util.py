"""Generic process helpers (debug logging and real-binary resolution)."""

from __future__ import annotations

import importlib.metadata
import os
import re
import shutil
import sys
from pathlib import Path

_REQUIREMENT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*")


def default_shims_dir() -> Path:
    data_home = os.environ.get("XDG_DATA_HOME")
    base = Path(data_home).expanduser() if data_home else Path.home() / ".local" / "share"
    return (base / "colophon" / "shims").resolve()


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


def _import_roots() -> list[Path]:
    """Directories that provide colophon and its installed dependencies."""
    roots: list[Path] = []
    seen: set[str] = set()
    pending = ["colophon"]
    while pending:
        name = pending.pop(0)
        key = re.sub(r"[-_.]+", "-", name).lower()
        if key in seen:
            continue
        seen.add(key)
        try:
            dist = importlib.metadata.distribution(name)
        except importlib.metadata.PackageNotFoundError:
            continue
        root = Path(str(dist.locate_file(""))).resolve()
        if root.is_dir() and root not in roots:
            roots.append(root)
        for requirement in dist.requires or []:
            match = _REQUIREMENT_NAME_RE.match(requirement.strip())
            if match:
                pending.append(match.group(0))
    return roots


def pythonpath_export(src_dir: Path | None, *, indent: str = "") -> str:
    """Shell export line that makes shims import colophon from installed packages too.

    Wrapped Python installs (nix buildPythonApplication) add site-packages with
    site.addsitedir(); child processes do not inherit that, so a bare interpreter
    path needs the roots spelled out.
    """
    dirs: list[str] = []
    if src_dir is not None and src_dir.is_dir():
        dirs.append(str(src_dir))
    for root in _import_roots():
        value = str(root)
        if value not in dirs:
            dirs.append(value)
    if not dirs:
        return ""
    return f'{indent}export PYTHONPATH="{":".join(dirs)}${{PYTHONPATH:+:$PYTHONPATH}}"\n'


def runtime_path_export(*, indent: str = "") -> str:
    """Append install-time bin dirs for age and ssh-keygen so Nix shims stay self-contained."""
    dirs: list[str] = []
    for tool in ("age", "age-keygen", "ssh-keygen"):
        found = shutil.which(tool)
        if not found:
            continue
        parent = str(Path(found).resolve().parent)
        if parent not in dirs:
            dirs.append(parent)
    if not dirs:
        return ""
    return f'{indent}export PATH="${{PATH:+$PATH:}}{":".join(dirs)}"\n'
