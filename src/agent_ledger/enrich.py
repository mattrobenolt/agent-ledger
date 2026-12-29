"""Client-side enrichment: reconstruct local git and pi session context from opaque GUIDs."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from .signing import ssh_pubkey_fingerprint, verify_dsse
from .spec import decode_statement, entry_id
from .util import git_output, git_repo_identity


def find_pi_session_file(session_id: str) -> str | None:
    """Locate a local pi session JSONL file matching `session_id`, if present on this machine."""
    if not session_id or len(session_id) < 6:
        return None
    sessions_root = Path(os.environ.get("PI_SESSIONS_DIR", "~/.pi/agent/sessions")).expanduser()
    if not sessions_root.is_dir():
        return None
    for match in sessions_root.glob(f"*/*_{session_id}*.jsonl"):
        if match.is_file():
            return str(match)
    return None


def enrich_git_commit(real_git: str | None, sha: str) -> dict[str, str] | None:
    """Read local git commit metadata for `sha` if available in the current repo."""
    if not real_git:
        return None
    subject = git_output(real_git, ["log", "-1", "--format=%s", sha])
    if subject is None:
        return None
    author = git_output(real_git, ["log", "-1", "--format=%an <%ae>", sha]) or ""
    repo = git_repo_identity(real_git)
    return {"sha": sha, "repo": repo, "subject": subject, "author": author}


def _signer_fp(envelope: dict[str, Any]) -> str:
    for sig in envelope.get("signatures") or []:
        keyid = sig.get("keyid") if isinstance(sig, dict) else None
        if isinstance(keyid, str) and keyid.strip():
            try:
                return ssh_pubkey_fingerprint(keyid)
            except ValueError:
                return keyid
    return "unknown"


def normalize_entry(
    entry: dict[str, Any],
    *,
    source: str,
    git_info: dict[str, str] | None = None,
    include_envelope: bool = False,
) -> dict[str, Any]:
    """Uniform record shape for both local cache hits and remote ledger hits."""
    env = entry.get("envelope", entry)
    stmt = decode_statement(env)
    pred = stmt.get("predicate", {})
    subjects = stmt.get("subject") or []
    primary_hash = (subjects[0].get("digest") or {}).get("sha256") if subjects else None
    session_id = str(pred.get("session") or (pred.get("actor") or {}).get("session") or "")

    local: dict[str, Any] = {}
    pi_log = find_pi_session_file(session_id)
    if pi_log:
        local["pi_session_file"] = pi_log
    if git_info:
        local["git"] = git_info

    out: dict[str, Any] = {
        "id": entry.get("id") or entry_id(env),
        "source": source,
        "verified": verify_dsse(env),
        "signer": _signer_fp(env),
        "session": session_id,
        "subject": primary_hash,
        "ts": pred.get("ts"),
        "local": local,
    }
    if pred.get("aliasOf"):
        out["aliasOf"] = pred["aliasOf"]
    if pred.get("ext"):
        out["ext"] = pred["ext"]
    if include_envelope:
        out["envelope"] = env
    return out
