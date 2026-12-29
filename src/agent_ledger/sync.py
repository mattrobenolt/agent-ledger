"""Remote public ledger HTTP client (Rekor-shaped /api/v1/* + DSSE)."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .signing import (
    read_pubkey_line,
    resolve_principal,
    resolve_signing_key,
    sign_statement,
    ssh_pubkey_fingerprint,
    verify_dsse,
)
from .spec import (
    build_statement,
    decode_statement,
    entry_id,
    git_commit_uri,
    git_patch_uri,
    github_subject_uri,
)

if TYPE_CHECKING:
    from .db import LedgerDB

DEFAULT_REMOTE_URL = "https://agent-ledger.m-a8f.workers.dev"


def default_remote_url() -> str | None:
    if "AGENT_LEDGER_REMOTE" in os.environ:
        raw = os.environ["AGENT_LEDGER_REMOTE"].strip()
        if not raw or raw.lower() in ("off", "none", "local", "0", "false"):
            return None
        return raw.rstrip("/")
    return DEFAULT_REMOTE_URL


def detect_github_login() -> str | None:
    """Detect the authenticated GitHub login via `gh api user`."""
    gh = shutil.which("gh")
    if not gh:
        return None
    try:
        res = subprocess.run(
            [gh, "api", "user", "--jq", ".login"],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except OSError, subprocess.SubprocessError:
        return None
    login = res.stdout.strip()
    return login if res.returncode == 0 and login else None


def resolve_or_detect_principal(db: LedgerDB | None, pubkey: str) -> str:
    """Resolve principal from env/config, cached meta, or gh CLI (if key is on GitHub)."""
    explicit = os.environ.get("AGENT_LEDGER_PRINCIPAL")
    if explicit:
        return explicit

    if db is not None:
        cached = db.get_meta(f"principal:{ssh_pubkey_fingerprint(pubkey)}")
        if cached:
            return cached

    base = resolve_principal(pubkey)
    if base.startswith("github:"):
        return base

    login = detect_github_login()
    if login:
        gh_keys = _fetch_github_pubkeys(login)
        if pubkey in gh_keys:
            detected = f"github:{login}"
            if db is not None:
                db.set_meta(f"principal:{ssh_pubkey_fingerprint(pubkey)}", detected)
            return detected

    return base


def _http_json(
    method: str,
    url: str,
    body: dict[str, Any] | None = None,
    *,
    timeout: float = 10.0,
) -> dict[str, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Accept": "application/json", "User-Agent": "agent-ledger/0.1"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} from {url}: {detail}") from exc


def artifact_to_statement(row: dict[str, Any], *, principal: str) -> dict[str, Any]:
    """Convert a local SQLite artifact row into a privacy-safe in-toto Statement v1."""
    kind = row["kind"]
    dotted_kind = {
        "commit": "git.commit",
        "pr": "github.pr",
        "issue": "github.issue",
        "comment": "github.comment",
        "review": "github.review",
    }.get(kind, kind)

    s_uri = row.get("subject_uri")
    if not s_uri:
        if kind == "commit":
            s_uri = git_commit_uri(row["external_id"])
        elif kind in ("pr", "issue", "comment", "review"):
            s_uri = github_subject_uri(kind, row["repo"], row["external_id"])
        else:
            s_uri = f"{kind}:{row['repo']}:{row['external_id']}"

    alias_uris: list[str] = []
    if row.get("patch_id"):
        alias_uris.append(git_patch_uri(row["patch_id"]))

    return build_statement(
        subject_uri=s_uri,
        kind=dotted_kind,
        principal=principal,
        agent=row["agent"],
        session_id=row["session_id"],
        ts=row["created_at"],
        agent_name=row.get("agent_name"),
        model=row.get("model"),
        alias_uris=alias_uris or None,
        alias_of_uri=row.get("alias_of_uri"),
    )


def sync_pending(
    db: LedgerDB,
    *,
    remote_url: str,
    signing_key: Path | None = None,
    principal: str | None = None,
    limit: int = 100,
) -> dict[str, int]:
    key_path = signing_key or resolve_signing_key()
    if not key_path:
        raise RuntimeError(
            "No SSH signing key found. Set AGENT_LEDGER_SIGNING_KEY or git user.signingkey."
        )
    pubkey = read_pubkey_line(key_path)
    resolved_principal = principal or resolve_or_detect_principal(db, pubkey)

    pending = db.pending_sync(limit=limit)
    if not pending:
        return {"synced": 0, "failed": 0}

    envelopes: list[tuple[int, str, dict[str, Any]]] = []
    for row in pending:
        stmt = artifact_to_statement(row, principal=resolved_principal)
        env = sign_statement(stmt, signing_key=key_path)
        envelopes.append((row["id"], entry_id(env), env))

    resp = _http_json(
        "POST",
        f"{remote_url.rstrip('/')}/api/v1/log/entries",
        {"entries": [env for _, _, env in envelopes]},
    )
    accepted = set(resp.get("accepted", []))
    synced = 0
    failed = 0
    for art_id, eid, env in envelopes:
        if eid in accepted or resp.get("ok"):
            db.mark_synced(art_id, env)
            synced += 1
        else:
            failed += 1
    return {"synced": synced, "failed": failed}


def remote_lookup(remote_url: str, hashes: list[str]) -> dict[str, list[dict[str, Any]]]:
    """Batch-lookup blind subject hashes via POST /api/v1/index/retrieve."""
    if not hashes:
        return {}
    resp = _http_json("POST", f"{remote_url.rstrip('/')}/api/v1/index/retrieve", {"hashes": hashes})
    return resp.get("results", {})


def remote_session(remote_url: str, session_id: str, *, limit: int = 50) -> list[dict[str, Any]]:
    """List entries for a session from a remote public ledger."""
    resp = _http_json(
        "POST",
        f"{remote_url.rstrip('/')}/api/v1/index/retrieve",
        {"session": session_id, "limit": limit},
    )
    return resp.get("entries", [])


def remote_get_entry(remote_url: str, eid: str) -> dict[str, Any]:
    """Fetch one DSSE log entry by content hash."""
    return _http_json("GET", f"{remote_url.rstrip('/')}/api/v1/log/entries/{eid}")


def _fetch_github_pubkeys(username: str) -> set[str]:
    keys: set[str] = set()
    headers = {"User-Agent": "agent-ledger/0.1"}

    req1 = urllib.request.Request(f"https://github.com/{username}.keys", headers=headers)
    with (
        contextlib.suppress(OSError, urllib.error.URLError),
        urllib.request.urlopen(req1, timeout=10.0) as resp,
    ):
        for line in resp.read().decode("utf-8", errors="replace").splitlines():
            parts = line.strip().split()
            if len(parts) >= 2:
                keys.add(f"{parts[0]} {parts[1]}")

    req2 = urllib.request.Request(
        f"https://api.github.com/users/{username}/ssh_signing_keys",
        headers={**headers, "Accept": "application/vnd.github+json"},
    )
    with (
        contextlib.suppress(OSError, urllib.error.URLError, ValueError),
        urllib.request.urlopen(req2, timeout=10.0) as resp,
    ):
        for item in json.loads(resp.read().decode("utf-8")):
            raw = str(item.get("key") or "").strip().split()
            if len(raw) >= 2:
                keys.add(f"{raw[0]} {raw[1]}")

    return keys


def verify_entry_offline(entry: dict[str, Any]) -> dict[str, Any]:
    """Independently verify entry ID, DSSE SSH signature, and principal key ownership."""
    env = entry.get("envelope", entry)
    expected_id = entry_id(env)
    id_ok = entry.get("id") in (None, expected_id)
    sig_ok = verify_dsse(env)

    stmt = decode_statement(env)
    pred = stmt.get("predicate", {})
    actor = pred.get("actor", {})
    principal = str(actor.get("principal") or "")
    sigs = env.get("signatures") or []
    keyids = [str(s.get("keyid") or "") for s in sigs if isinstance(s, dict)]

    principal_ok = False
    if principal.startswith("ssh:"):
        fp = principal[4:]
        principal_ok = any(ssh_pubkey_fingerprint(k) == fp for k in keyids if k)
    elif principal.startswith("github:"):
        allowed = _fetch_github_pubkeys(principal[7:])
        principal_ok = any(k in allowed for k in keyids)

    return {
        "ok": bool(id_ok and sig_ok and principal_ok),
        "id": expected_id,
        "id_ok": id_ok,
        "sig_ok": sig_ok,
        "principal_ok": principal_ok,
        "principal": principal,
        "kind": pred.get("kind"),
        "actor": actor,
        "ts": pred.get("ts"),
    }


def spawn_background_sync() -> None:
    """Fire-and-forget detached sync when AGENT_LEDGER_REMOTE is configured."""
    if not default_remote_url():
        return
    if os.environ.get("AGENT_LEDGER_AUTO_SYNC", "1") == "0":
        return
    with contextlib.suppress(OSError):
        subprocess.Popen(
            [sys.executable, "-m", "agent_ledger.cli", "sync", "--quiet"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
