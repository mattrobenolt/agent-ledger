"""Optional `age` encryption for sealing private provenance fields to SSH/age keys."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .signing import resolve_signing_key


def _age_bin() -> str | None:
    return shutil.which("age")


def seal_json(data: dict[str, Any], *, recipients: list[str]) -> str:
    """Encrypt a JSON object with `age -a` to one or more SSH or age public keys."""
    age = _age_bin()
    if not age:
        raise RuntimeError("`age` binary not found on PATH")
    if not recipients:
        raise ValueError("at least one recipient public key is required")

    cmd = [age, "-a"]
    for r in recipients:
        cmd.extend(["-r", r.strip()])

    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    res = subprocess.run(cmd, input=raw, capture_output=True, timeout=10)
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"age encrypt failed: {err}")
    return res.stdout.decode("utf-8").strip()


def unseal_json(armored: str, *, identity: Path | None = None) -> dict[str, Any] | None:
    """Attempt to decrypt an `age`-armored JSON blob using a local SSH/age identity key."""
    age = _age_bin()
    if not age or "BEGIN AGE ENCRYPTED FILE" not in armored:
        return None

    explicit = os.environ.get("AGENT_LEDGER_IDENTITY")
    key_path = identity or (Path(explicit).expanduser() if explicit else resolve_signing_key())
    if not key_path or not key_path.is_file():
        return None

    res = subprocess.run(
        [age, "-d", "-i", str(key_path)],
        input=(armored.strip() + "\n").encode("utf-8"),
        capture_output=True,
        timeout=10,
    )
    if res.returncode != 0:
        return None
    try:
        parsed = json.loads(res.stdout.decode("utf-8"))
    except UnicodeDecodeError, json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None
