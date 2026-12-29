"""DSSE signing and verification using OpenSSH SSHSIG."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .config import get_str_setting
from .spec import (
    IN_TOTO_PAYLOAD_TYPE,
    SSHSIG_NAMESPACE,
    canonical_json,
    decode_statement,
    dsse_pae,
)
from .util import find_real_binary

_LITERAL_KEY_PREFIXES = (
    "key::",
    "ssh-rsa ",
    "ssh-ed25519 ",
    "ecdsa-sha2-",
    "sk-ssh-",
    "sk-ecdsa-",
)


def _ssh_sign_program() -> str:
    return _git_config("gpg.ssh.program") or shutil.which("ssh-keygen") or "ssh-keygen"


def _ssh_verify_program() -> str:
    # Programs like 1Password's op-ssh-sign only implement `-Y sign`, not `-Y verify`.
    return shutil.which("ssh-keygen") or "ssh-keygen"


def is_literal_pubkey(value: str) -> bool:
    return value.strip().startswith(_LITERAL_KEY_PREFIXES)


def _normalize_literal_pubkey(value: str) -> str:
    stripped = value.strip().removeprefix("key::").strip()
    parts = stripped.split()
    if len(parts) < 2:
        raise ValueError(f"Invalid literal SSH public key: {value!r}")
    return f"{parts[0]} {parts[1]}"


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


def resolve_signing_key() -> Path | str | None:
    """Return an on-disk key Path or a literal SSH public key string (for ssh-agent/1Password)."""
    for raw in (
        get_str_setting("signing_key", "COLOPHON_SIGNING_KEY"),
        _git_config("user.signingkey"),
    ):
        if not raw:
            continue
        if is_literal_pubkey(raw):
            return _normalize_literal_pubkey(raw)
        p = Path(raw).expanduser()
        if p.exists():
            return p

    for candidate in ("~/.ssh/id_ed25519", "~/.ssh/id_rsa"):
        p = Path(candidate).expanduser()
        if p.exists():
            return p
    return None


def read_pubkey_line(signing_key: Path | str) -> str:
    if isinstance(signing_key, str):
        return _normalize_literal_pubkey(signing_key)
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


def _read_ssh_string(buf: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(buf):
        raise ValueError("Truncated SSH key blob")
    (length,) = struct.unpack(">I", buf[offset : offset + 4])
    end = offset + 4 + length
    if end > len(buf):
        raise ValueError("Truncated SSH key string")
    return buf[offset + 4 : end], end


def check_key_policy(pubkey_line: str) -> tuple[bool, str]:
    """Check whether an SSH public key meets Colophon's CNSA 2.0-aligned algorithm floor."""
    parts = pubkey_line.strip().split()
    if len(parts) < 2:
        return False, "invalid SSH public key"
    ktype = parts[0]
    if ktype in ("ssh-ed25519", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"):
        return True, ktype
    if ktype == "ssh-rsa":
        try:
            blob = base64.b64decode(parts[1])
            _, off = _read_ssh_string(blob, 0)  # key type
            _, off = _read_ssh_string(blob, off)  # e
            n_bytes, _ = _read_ssh_string(blob, off)  # n (mpint)
        except Exception as exc:
            return False, f"invalid ssh-rsa key ({exc})"
        n_unsigned = n_bytes.lstrip(b"\x00")
        bits = len(n_unsigned) * 8
        if len(n_unsigned) < 384:
            return False, f"ssh-rsa {bits}-bit (< 3072-bit minimum)"
        return True, f"ssh-rsa {bits}-bit"
    return False, f"disallowed algorithm: {ktype}"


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
    signing_key: Path | str | None = None,
    payload_type: str = IN_TOTO_PAYLOAD_TYPE,
) -> dict[str, Any]:
    """Wrap an in-toto Statement in a DSSE envelope signed with OpenSSH SSHSIG over PAE bytes."""
    key_ref = signing_key or resolve_signing_key()
    if not key_ref:
        raise RuntimeError(
            "No SSH signing key found. Set COLOPHON_SIGNING_KEY or git user.signingkey."
        )

    pubkey = read_pubkey_line(key_ref)
    payload_bytes = canonical_json(statement)
    pae = dsse_pae(payload_type, payload_bytes)
    sign_prog = _ssh_sign_program()

    if isinstance(key_ref, str):
        # Literal pubkey string (1Password / ssh-agent): write temp .pub file like git does.
        with tempfile.TemporaryDirectory() as td:
            pub_file = Path(td) / "signing_key.pub"
            pub_file.write_text(pubkey + "\n", encoding="utf-8")
            res = subprocess.run(
                [sign_prog, "-Y", "sign", "-f", str(pub_file), "-n", SSHSIG_NAMESPACE],
                input=pae,
                capture_output=True,
                timeout=15,
            )
    else:
        res = subprocess.run(
            [sign_prog, "-Y", "sign", "-f", str(key_ref), "-n", SSHSIG_NAMESPACE],
            input=pae,
            capture_output=True,
            timeout=15,
        )

    if res.returncode != 0:
        raise RuntimeError(
            f"{sign_prog} -Y sign failed: {res.stderr.decode('utf-8', errors='replace').strip()}"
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
    ssh_keygen = _ssh_verify_program()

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
