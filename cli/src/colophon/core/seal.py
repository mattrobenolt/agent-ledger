"""In-process `age` encryption via `pyrage`, with `age` CLI fallback for Nix builds."""

from __future__ import annotations

import base64
import json
import os
import shutil
import stat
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


def default_seal_key_path() -> Path:
    explicit = os.environ.get("COLOPHON_IDENTITY")
    if explicit:
        return Path(explicit).expanduser()
    xdg_cfg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg_cfg).expanduser() if xdg_cfg else Path.home() / ".config"
    return base / "colophon" / "seal.key"


def default_recipients_path() -> Path:
    xdg_cfg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg_cfg).expanduser() if xdg_cfg else Path.home() / ".config"
    return base / "colophon" / "recipients"


def read_seal_public_key(key_path: Path) -> str | None:
    """Extract the `age1...` public recipient from a native age identity file."""
    if not key_path.is_file():
        return None
    text = key_path.read_text(encoding="utf-8", errors="ignore")
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("# public key:"):
            pub = stripped.removeprefix("# public key:").strip()
            if pub.startswith("age1"):
                return pub
    if _PYRAGE is not None:
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("AGE-SECRET-KEY-1"):
                return str(_PYRAGE.x25519.Identity.from_str(stripped).to_public())
    age_keygen = shutil.which("age-keygen")
    if age_keygen:
        res = subprocess.run(
            [age_keygen, "-y", str(key_path)], capture_output=True, text=True, timeout=5
        )
        if res.returncode == 0 and res.stdout.strip().startswith("age1"):
            return res.stdout.strip()
    return None


def generate_seal_key(key_path: Path | None = None, *, force: bool = False) -> tuple[Path, str]:
    """Generate a native `age` X25519 identity at `key_path` (0600) and return (path, pubkey)."""
    dest = (key_path or default_seal_key_path()).expanduser()
    if dest.exists() and not force:
        raise FileExistsError(f"Seal key already exists: {dest} (pass --force to overwrite)")
    dest.parent.mkdir(parents=True, exist_ok=True)

    if _PYRAGE is not None:
        ident = _PYRAGE.x25519.Identity.generate()
        pub = str(ident.to_public())
        content = f"# colophon age X25519 seal key\n# public key: {pub}\n{ident}\n"
        dest.write_text(content, encoding="utf-8")
    else:
        age_keygen = shutil.which("age-keygen")
        if not age_keygen:
            raise RuntimeError("Neither `pyrage` nor `age-keygen` is available")
        res = subprocess.run([age_keygen, "-o", str(dest)], capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"age-keygen failed: {res.stderr.strip()}")
        pub = read_seal_public_key(dest) or ""

    dest.chmod(stat.S_IRUSR | stat.S_IWUSR)
    return dest, pub


def add_recipient(key_or_path: str) -> str:
    """Validate and append an age1... or ssh-... public key to ~/.config/colophon/recipients."""
    raw = key_or_path.strip()
    p = Path(raw).expanduser()
    if p.is_file():
        raw = p.read_text(encoding="utf-8").strip().splitlines()[0].strip()

    if not raw.startswith(("age1", "ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-")):
        raise ValueError("Expected an `age1...` or SSH public key (or path to a .pub file)")

    if _PYRAGE is not None:
        _parse_recipient(raw)

    dest = default_recipients_path()
    dest.parent.mkdir(parents=True, exist_ok=True)
    existing = (
        [
            line.strip()
            for line in dest.read_text(encoding="utf-8", errors="ignore").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        if dest.is_file()
        else []
    )
    is_pq = raw.startswith("age1pq1")
    if existing:
        existing_pq = any(e.startswith("age1pq1") for e in existing)
        existing_classic = any(not e.startswith("age1pq1") for e in existing)
        if (is_pq and existing_classic) or (not is_pq and existing_pq):
            raise ValueError(
                "age cannot mix post-quantum (age1pq1...) and classic (age1.../ssh-...) "
                "recipients in the same recipients file; use all age1pq1 or all classic keys"
            )
    if raw not in existing:
        with dest.open("a", encoding="utf-8") as fh:
            fh.write(raw + "\n")
    return raw


def remove_recipient(pattern: str) -> int:
    """Remove recipients matching `pattern` (exact or substring) from recipients file."""
    dest = default_recipients_path()
    if not dest.is_file():
        return 0
    lines = dest.read_text(encoding="utf-8", errors="ignore").splitlines()
    kept: list[str] = []
    removed = 0
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and pattern in stripped:
            removed += 1
        else:
            kept.append(line)
    if removed:
        dest.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8")
    return removed


def resolve_recipients(signing_pubkey: str | None = None) -> list[str]:
    """Collect deduplicated age/SSH recipients from seal.key, recipients file, env, and SSH key."""
    out: list[str] = []
    seen: set[str] = set()

    def _add(raw: str | None) -> None:
        if not raw:
            return
        line = raw.strip()
        if not line or line.startswith("#") or line in seen:
            return
        seen.add(line)
        out.append(line)

    # 1. Local native age X25519 seal key (if present)
    _add(read_seal_public_key(default_seal_key_path()))

    # 2. Recipients file (~/.config/colophon/recipients)
    rcpts_file = default_recipients_path()
    if rcpts_file.is_file():
        for line in rcpts_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            _add(line)

    # 3. COLOPHON_RECIPIENTS env var (newline- or comma-separated)
    env_rcpts = os.environ.get("COLOPHON_RECIPIENTS", "").strip()
    if env_rcpts:
        for chunk in env_rcpts.replace(",", "\n").splitlines():
            _add(chunk)

    # 4. Include SSH signing pubkey by default only for age-compatible SSH types (ed25519/rsa).
    age_ssh_ok = bool(signing_pubkey and signing_pubkey.startswith(("ssh-ed25519 ", "ssh-rsa ")))
    if age_ssh_ok and (not out or (not rcpts_file.is_file() and not env_rcpts)):
        _add(signing_pubkey)

    return out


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
    """Encrypt a JSON object to one or more SSH, X25519, or post-quantum age1pq1 public keys."""
    if not recipients:
        raise ValueError("at least one recipient public key is required")
    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    needs_cli = any(r.strip().startswith("age1pq1") for r in recipients)
    if _PYRAGE is not None and not needs_cli:
        parsed = [_parse_recipient(r) for r in recipients]
        ct = _PYRAGE.encrypt(raw, parsed)
    else:
        ct = _seal_with_cli(raw, recipients)
    return base64.b64encode(ct).decode("ascii")


def _candidate_identity_paths(explicit_identity: Path | None) -> list[Path]:
    paths: list[Path] = []
    if explicit_identity:
        if explicit_identity.is_file():
            paths.append(explicit_identity)
        return paths
    seal_key = default_seal_key_path()
    if seal_key.is_file():
        paths.append(seal_key)
    key_ref = resolve_signing_key()
    if isinstance(key_ref, Path) and key_ref.is_file() and key_ref not in paths:
        paths.append(key_ref)
    return paths


def unseal_json(encoded: str, *, identity: Path | None = None) -> dict[str, Any] | None:
    """Attempt to decrypt a base64-encoded `age` ciphertext using any local X25519 or SSH key."""
    candidates = _candidate_identity_paths(identity)
    if not candidates:
        return None

    try:
        ct = base64.b64decode(encoded)
    except Exception:
        return None

    pt: bytes | None = None
    for key_path in candidates:
        if _PYRAGE is not None:
            identities = _load_identities(key_path)
            if identities:
                try:
                    pt = _PYRAGE.decrypt(ct, identities)
                except Exception:
                    pt = None
                if pt is not None:
                    break
        # Fallback to `age` CLI (supports post-quantum AGE-SECRET-KEY-PQ-1 and Nix builds).
        pt = _unseal_with_cli(ct, key_path)
        if pt is not None:
            break

    if pt is None:
        return None
    try:
        parsed = json.loads(pt.decode("utf-8"))
    except Exception:
        return None
    return parsed if isinstance(parsed, dict) else None
