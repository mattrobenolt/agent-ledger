"""DSSE signing and verification using OpenSSH SSHSIG."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .spec import (
    IN_TOTO_PAYLOAD_TYPE,
    SSHSIG_NAMESPACE,
    canonical_json,
    decode_statement,
    dsse_pae,
)
from .util import find_real_binary


def _ssh_keygen() -> str:
    return _git_config("gpg.ssh.program") or shutil.which("ssh-keygen") or "ssh-keygen"


def _git_config(key: str) -> str | None:
    git = shutil.which("git")
    if not git:
        return None
    try:
        res = subprocess.run(
            [git, "config", "--get", key], capture_output=True, text=True, timeout=3
        )
    except OSError, subprocess.SubprocessError:
        return None
    return res.stdout.strip() if res.returncode == 0 and res.stdout.strip() else None


def _allowed_signers_config() -> str | None:
    real_git = find_real_binary("git", exclude_dir=os.environ.get("COLOPHON_SHIM_DIR"))
    if not real_git:
        return None
    try:
        res = subprocess.run(
            [real_git, "config", "--get", "gpg.ssh.allowedsignersfile"],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except OSError, subprocess.SubprocessError:
        return None
    return res.stdout.strip() if res.returncode == 0 and res.stdout.strip() else None


def resolve_signing_key() -> Path | None:
    explicit = os.environ.get("COLOPHON_SIGNING_KEY")
    if explicit:
        p = Path(explicit).expanduser()
        return p if p.exists() else None

    git_key = _git_config("user.signingkey")
    if git_key:
        p = Path(git_key).expanduser()
        if p.exists():
            return p

    for candidate in ("~/.ssh/id_ed25519", "~/.ssh/id_rsa"):
        p = Path(candidate).expanduser()
        if p.exists():
            return p
    return None


def read_pubkey_line(signing_key: Path) -> str:
    if signing_key.suffix == ".pub":
        raw = signing_key.read_text(encoding="utf-8").strip()
    else:
        pub_path = Path(f"{signing_key}.pub")
        if pub_path.exists():
            raw = pub_path.read_text(encoding="utf-8").strip()
        else:
            res = subprocess.run(
                ["ssh-keygen", "-y", "-f", str(signing_key)],
                capture_output=True,
                text=True,
                check=True,
                timeout=5,
            )
            raw = res.stdout.strip()
    parts = raw.split()
    if len(parts) < 2:
        raise ValueError(f"Invalid SSH public key: {raw!r}")
    return f"{parts[0]} {parts[1]}"


def ssh_pubkey_fingerprint(pubkey_line: str) -> str:
    parts = pubkey_line.strip().split()
    if len(parts) < 2:
        raise ValueError("Invalid SSH public key")
    raw = base64.b64decode(parts[1])
    digest = base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")
    return f"SHA256:{digest}"


def resolve_principal(pubkey_line: str | None = None) -> str:
    explicit = os.environ.get("COLOPHON_PRINCIPAL")
    if explicit:
        return explicit

    gh_user = os.environ.get("GITHUB_USER") or _git_config("github.user")
    if gh_user:
        return f"github:{gh_user}"

    if pubkey_line:
        return f"ssh:{ssh_pubkey_fingerprint(pubkey_line)}"
    return "ssh:unknown"


def enrich_signer_from_allowed_signers(pubkey_line: str) -> str | None:
    """Look up a signing pubkey in git's configured allowed_signers file."""
    parts = pubkey_line.strip().split()
    if len(parts) < 2:
        return None
    target_key = f"{parts[0]} {parts[1]}"

    cfg_path = _allowed_signers_config()
    candidates = [cfg_path] if cfg_path else ["~/.ssh/allowed_signers"]

    for raw_path in candidates:
        p = Path(raw_path).expanduser()
        if not p.is_file():
            continue
        with contextlib.suppress(OSError):
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                cols = stripped.split()
                if len(cols) >= 3 and f"{cols[1]} {cols[2]}" == target_key:
                    return cols[0]
    return None


def sign_statement(
    statement: dict[str, Any],
    *,
    signing_key: Path | None = None,
    payload_type: str = IN_TOTO_PAYLOAD_TYPE,
) -> dict[str, Any]:
    """Wrap an in-toto Statement in a DSSE envelope signed with OpenSSH SSHSIG over PAE bytes."""
    key_path = signing_key or resolve_signing_key()
    if not key_path:
        raise RuntimeError(
            "No SSH signing key found. Set COLOPHON_SIGNING_KEY or git user.signingkey."
        )

    pubkey = read_pubkey_line(key_path)
    payload_bytes = canonical_json(statement)
    pae = dsse_pae(payload_type, payload_bytes)

    ssh_keygen = _ssh_keygen()
    res = subprocess.run(
        [ssh_keygen, "-Y", "sign", "-f", str(key_path), "-n", SSHSIG_NAMESPACE],
        input=pae,
        capture_output=True,
        timeout=10,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"ssh-keygen -Y sign failed: {res.stderr.decode('utf-8', errors='replace').strip()}"
        )

    sig_armored = res.stdout.strip()
    return {
        "payloadType": payload_type,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": [
            {
                "keyid": pubkey,
                "sig": base64.b64encode(sig_armored).decode("ascii"),
            }
        ],
    }


def verify_dsse(envelope: dict[str, Any]) -> bool:
    """Verify at least one SSHSIG signature in a DSSE envelope over DSSE PAE bytes."""
    payload_type = envelope.get("payloadType")
    payload_b64 = envelope.get("payload")
    sigs = envelope.get("signatures")
    if (
        not isinstance(payload_type, str)
        or not isinstance(payload_b64, str)
        or not isinstance(sigs, list)
        or not sigs
    ):
        return False

    try:
        payload_bytes = base64.b64decode(payload_b64)
        stmt = decode_statement(envelope)
    except KeyError, TypeError, ValueError:
        return False

    principal = str(stmt.get("predicate", {}).get("actor", {}).get("principal") or "principal")
    pae = dsse_pae(payload_type, payload_bytes)
    ssh_keygen = _ssh_keygen()

    for sig_entry in sigs:
        if not isinstance(sig_entry, dict):
            continue
        keyid = sig_entry.get("keyid")
        sig_b64 = sig_entry.get("sig")
        if not isinstance(keyid, str) or not isinstance(sig_b64, str):
            continue
        try:
            sig_bytes = base64.b64decode(sig_b64)
        except ValueError:
            sig_bytes = None
        if sig_bytes is None or b"BEGIN SSH SIGNATURE" not in sig_bytes:
            continue

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            allowed = td_path / "allowed_signers"
            sig_file = td_path / "pae.sig"
            allowed.write_text(f"{principal} {keyid}\n", encoding="utf-8")
            sig_file.write_bytes(sig_bytes + b"\n")

            res = subprocess.run(
                [
                    ssh_keygen,
                    "-Y",
                    "verify",
                    "-f",
                    str(allowed),
                    "-I",
                    principal,
                    "-n",
                    SSHSIG_NAMESPACE,
                    "-s",
                    str(sig_file),
                ],
                input=pae,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
            )
            if res.returncode == 0:
                return True

    return False
