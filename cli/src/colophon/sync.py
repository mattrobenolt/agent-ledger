"""Remote public ledger HTTP client (Rekor-shaped /api/v1/* + opaque DSSE)."""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from typing import TYPE_CHECKING, Any

from .signing import ssh_pubkey_fingerprint, verify_dsse
from .spec import decode_statement, entry_id

if TYPE_CHECKING:
    from .db import LedgerDB

DEFAULT_REMOTE_URL = "https://colophon.m-a8f.workers.dev"


def default_remote_url() -> str | None:
    if "COLOPHON_REMOTE" in os.environ:
        raw = os.environ["COLOPHON_REMOTE"].strip()
        if not raw or raw.lower() in ("off", "none", "local", "0", "false"):
            return None
        return raw.rstrip("/")
    return DEFAULT_REMOTE_URL


def _http_json(
    method: str,
    url: str,
    body: dict[str, Any] | None = None,
    *,
    timeout: float = 10.0,
) -> dict[str, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Accept": "application/json", "User-Agent": "colophon/0.1"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} from {url}: {detail}") from exc


def fetch_github_pubkeys(username: str) -> set[str]:
    """Client-side helper to bind an opaque SSH signer key to a GitHub username."""
    keys: set[str] = set()
    headers = {"User-Agent": "colophon/0.1"}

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


def sync_pending(db: LedgerDB, *, remote_url: str, limit: int = 100) -> dict[str, int]:
    """Flush already-signed DSSE envelopes from the local outbox to the remote ledger."""
    pending = db.pending_sync(limit=limit)
    if not pending:
        return {"synced": 0, "failed": 0}

    resp = _http_json(
        "POST",
        f"{remote_url.rstrip('/')}/api/v1/log/entries",
        {"entries": [row["envelope"] for row in pending]},
    )
    accepted = set(resp.get("accepted", []))
    synced = 0
    failed = 0
    for row in pending:
        eid = row["id"]
        if eid in accepted or resp.get("ok"):
            db.mark_synced(eid)
            synced += 1
        else:
            failed += 1
    return {"synced": synced, "failed": failed}


def remote_lookup(remote_url: str, hashes: list[str]) -> dict[str, list[dict[str, Any]]]:
    if not hashes:
        return {}
    resp = _http_json("POST", f"{remote_url.rstrip('/')}/api/v1/index/retrieve", {"hashes": hashes})
    return resp.get("results", {})


def remote_session(remote_url: str, session_id: str, *, limit: int = 50) -> list[dict[str, Any]]:
    resp = _http_json(
        "POST",
        f"{remote_url.rstrip('/')}/api/v1/index/retrieve",
        {"session": session_id, "limit": limit},
    )
    return resp.get("entries", [])


def remote_get_entry(remote_url: str, eid: str) -> dict[str, Any]:
    return _http_json("GET", f"{remote_url.rstrip('/')}/api/v1/log/entries/{eid}")


def remote_info(remote_url: str) -> dict[str, Any]:
    return _http_json("GET", f"{remote_url.rstrip('/')}/api/v1/info")


def verify_entry_offline(
    entry: dict[str, Any], *, github_user: str | None = None
) -> dict[str, Any]:
    """Verify entry ID, DSSE SSH signature, and optional client-side GitHub key ownership."""
    env = entry.get("envelope", entry)
    expected_id = entry_id(env)
    id_ok = entry.get("id") in (None, expected_id)
    sig_ok = verify_dsse(env)

    stmt = decode_statement(env)
    pred = stmt.get("predicate", {})
    session_id = str(pred.get("session") or (pred.get("actor") or {}).get("session") or "")
    sigs = env.get("signatures") or []
    keyids = [str(s.get("keyid") or "") for s in sigs if isinstance(s, dict) and s.get("keyid")]
    signer_fp = ssh_pubkey_fingerprint(keyids[0]) if keyids else "unknown"

    github_ok: bool | None = None
    if github_user:
        allowed = fetch_github_pubkeys(github_user)
        github_ok = any(k in allowed for k in keyids)

    ok = bool(id_ok and sig_ok and (github_ok is not False))
    return {
        "ok": ok,
        "id": expected_id,
        "id_ok": id_ok,
        "sig_ok": sig_ok,
        "signer": signer_fp,
        "session": session_id,
        "github_user": github_user,
        "github_key_match": github_ok,
        "ts": pred.get("ts"),
    }


def spawn_background_sync() -> None:
    if not default_remote_url():
        return
    if os.environ.get("COLOPHON_AUTO_SYNC", "1") == "0":
        return
    with contextlib.suppress(OSError):
        subprocess.Popen(
            [sys.executable, "-m", "colophon.cli", "sync", "--quiet"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
