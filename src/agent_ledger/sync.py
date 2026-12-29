"""Remote public ledger HTTP client (Rekor-shaped /api/v1/* + DSSE)."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .signing import read_pubkey_line, resolve_principal, resolve_signing_key, sign_statement
from .spec import build_statement, entry_id, git_commit_uri, git_patch_uri, github_subject_uri

if TYPE_CHECKING:
    from .db import LedgerDB


def default_remote_url() -> str | None:
    url = os.environ.get("AGENT_LEDGER_REMOTE")
    return url.rstrip("/") if url else None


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
    resolved_principal = principal or resolve_principal(pubkey)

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
