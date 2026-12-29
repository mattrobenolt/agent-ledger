"""In-process `age` encryption via `pyrage`, with `age` CLI fallback for Nix builds."""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .signing import resolve_signing_key

if TYPE_CHECKING:
    import pyrage

_PYRAGE: Any
try:
    import pyrage as _pyrage_mod

    _PYRAGE = _pyrage_mod
except ImportError:  # pragma: no cover - Nix build wraps `age` binary instead of pyrage
    _PYRAGE = None


def _seal_with_cli(raw: bytes, recipients: list[str]) -> bytes:
    age = shutil.which("age")
    if not age:
        raise RuntimeError("Neither `pyrage` nor `age` binary is available for sealing")
    cmd = [age]
    for r in recipients:
        cmd.extend(["-r", r.strip()])
    res = subprocess.run(cmd, input=raw, capture_output=True, timeout=10)
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"age encrypt failed: {err}")
    return res.stdout


def _unseal_with_cli(ct: bytes, key_path: Path) -> bytes | None:
    age = shutil.which("age")
    if not age:
        return None
    res = subprocess.run(
        [age, "-d", "-i", str(key_path)], input=ct, capture_output=True, timeout=10
    )
    return res.stdout if res.returncode == 0 else None


def _parse_recipient(raw: str) -> pyrage.ssh.Recipient | pyrage.x25519.Recipient:
    s = raw.strip()
    if s.startswith("age1"):
        return _PYRAGE.x25519.Recipient.from_str(s)
    return _PYRAGE.ssh.Recipient.from_str(s)


def _load_identities(key_path: Path) -> list[pyrage.ssh.Identity | pyrage.x25519.Identity]:
    raw = key_path.read_bytes()
    identities: list[pyrage.ssh.Identity | pyrage.x25519.Identity] = []
    text = raw.decode("utf-8", errors="ignore")
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("AGE-SECRET-KEY-1"):
            identities.append(_PYRAGE.x25519.Identity.from_str(stripped))
    if identities:
        return identities
    try:
        identities.append(_PYRAGE.ssh.Identity.from_buffer(raw))
    except Exception:
        return []
    return identities


def seal_json(data: dict[str, Any], *, recipients: list[str]) -> str:
    """Encrypt a JSON object to one or more SSH or X25519 public keys."""
    if not recipients:
        raise ValueError("at least one recipient public key is required")
    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if _PYRAGE is not None:
        parsed = [_parse_recipient(r) for r in recipients]
        ct = _PYRAGE.encrypt(raw, parsed)
    else:
        ct = _seal_with_cli(raw, recipients)
    return base64.b64encode(ct).decode("ascii")


def _default_identity_path() -> Path | None:
    explicit = os.environ.get("COLOPHON_IDENTITY")
    if explicit:
        p = Path(explicit).expanduser()
        return p if p.is_file() else None
    dedicated = Path("~/.config/colophon/seal.key").expanduser()
    if dedicated.is_file():
        return dedicated
    key_ref = resolve_signing_key()
    if isinstance(key_ref, Path) and key_ref.is_file():
        return key_ref
    return None


def unseal_json(encoded: str, *, identity: Path | None = None) -> dict[str, Any] | None:
    """Attempt to decrypt a base64-encoded `age` ciphertext using a local SSH or X25519 key."""
    key_path = identity or _default_identity_path()
    if not key_path or not key_path.is_file():
        return None

    try:
        ct = base64.b64decode(encoded)
    except Exception:
        return None

    if _PYRAGE is not None:
        identities = _load_identities(key_path)
        if not identities:
            return None
        try:
            pt = _PYRAGE.decrypt(ct, identities)
        except Exception:
            return None
    else:
        pt_opt = _unseal_with_cli(ct, key_path)
        if pt_opt is None:
            return None
        pt = pt_opt

    try:
        parsed = json.loads(pt.decode("utf-8"))
    except Exception:
        return None
    return parsed if isinstance(parsed, dict) else None
