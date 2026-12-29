"""In-process `age` encryption via `pyrage` (supports SSH and native X25519 keys)."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
from typing import Any

import pyrage

from .signing import resolve_signing_key


def _parse_recipient(raw: str) -> pyrage.ssh.Recipient | pyrage.x25519.Recipient:
    s = raw.strip()
    if s.startswith("age1"):
        return pyrage.x25519.Recipient.from_str(s)
    return pyrage.ssh.Recipient.from_str(s)


def _load_identities(
    key_path: Path,
) -> list[pyrage.ssh.Identity | pyrage.x25519.Identity]:
    raw = key_path.read_bytes()
    identities: list[pyrage.ssh.Identity | pyrage.x25519.Identity] = []
    text = raw.decode("utf-8", errors="ignore")
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("AGE-SECRET-KEY-1"):
            identities.append(pyrage.x25519.Identity.from_str(stripped))
    if identities:
        return identities
    try:
        identities.append(pyrage.ssh.Identity.from_buffer(raw))
    except Exception:
        return []
    return identities


def seal_json(data: dict[str, Any], *, recipients: list[str]) -> str:
    """Encrypt a JSON object with `pyrage` to one or more SSH or X25519 public keys."""
    if not recipients:
        raise ValueError("at least one recipient public key is required")
    parsed = [_parse_recipient(r) for r in recipients]
    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ct = pyrage.encrypt(raw, parsed)
    return base64.b64encode(ct).decode("ascii")


def unseal_json(encoded: str, *, identity: Path | None = None) -> dict[str, Any] | None:
    """Attempt to decrypt a base64-encoded `age` ciphertext using a local SSH or X25519 key."""
    explicit = os.environ.get("COLOPHON_IDENTITY")
    key_path = identity or (Path(explicit).expanduser() if explicit else resolve_signing_key())
    if not key_path or not key_path.is_file():
        return None

    identities = _load_identities(key_path)
    if not identities:
        return None

    try:
        ct = base64.b64decode(encoded)
        pt = pyrage.decrypt(ct, identities)
        parsed = json.loads(pt.decode("utf-8"))
    except Exception:
        return None
    return parsed if isinstance(parsed, dict) else None
