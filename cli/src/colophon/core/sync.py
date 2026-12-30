"""Remote public ledger HTTP client (Rekor-shaped /api/v1/* + opaque DSSE)."""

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

from .config import get_bool_setting, get_str_setting
from .signing import ssh_pubkey_fingerprint, verify_dsse
from .spec import decode_statement, entry_id

if TYPE_CHECKING:
    from .db import LedgerDB

DEFAULT_REMOTE_URL = "https://colophon.m-a8f.workers.dev"


def default_remote_url() -> str | None:
    raw = get_str_setting("remote", "COLOPHON_REMOTE", default=DEFAULT_REMOTE_URL)
    if not raw or raw.lower() in ("off", "none", "local", "0", "false"):
        return None
    return raw.rstrip("/")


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


def sync_pending(
    db: LedgerDB, *, remote_url: str, limit: int = 100, chunk_size: int = 20
) -> dict[str, int]:
    """Flush already-signed DSSE envelopes from the local outbox in small chunks."""
    pending = db.pending_sync(limit=limit)
    if not pending:
        return {"synced": 0, "failed": 0}

    synced = 0
    failed = 0
    url = f"{remote_url.rstrip('/')}/api/v1/log/entries"
    for offset in range(0, len(pending), max(1, chunk_size)):
        batch = pending[offset : offset + max(1, chunk_size)]
        resp = _http_json(
            "POST",
            url,
            {"entries": [row["envelope"] for row in batch]},
            timeout=30.0,
        )
        accepted = set(resp.get("accepted", []))
        for row in batch:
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
    entry: dict[str, Any],
    *,
    identity: str | None = None,
    identity_pubkeys: set[str] | None = None,
) -> dict[str, Any]:
    """Verify entry ID, DSSE SSH signature, and optional identity key ownership."""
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

    identity_ok: bool | None = None
    if identity:
        allowed = identity_pubkeys or set()
        identity_ok = any(k in allowed for k in keyids)

    ok = bool(id_ok and sig_ok and (identity_ok is not False))
    return {
        "ok": ok,
        "id": expected_id,
        "id_ok": id_ok,
        "sig_ok": sig_ok,
        "signer": signer_fp,
        "session": session_id,
        "identity": identity,
        "identity_key_match": identity_ok,
        "ts": pred.get("ts"),
    }


def _background_sync_cmd() -> list[str]:
    """Build a command that can invoke `colo sync --quiet` even under Nix Python wrappers.

    Under Nix `buildPythonApplication`, `sys.executable` is a bare Python interpreter
    without `colophon` on `sys.path`; `site.addsitedir(...)` lives inside the `colo`
    entrypoint script (`sys.argv[0]` or `colo` on PATH).
    """
    argv0 = Path(sys.argv[0]) if sys.argv and sys.argv[0] else None
    if (
        argv0
        and argv0.name in ("colo", ".colo-wrapped")
        and argv0.is_file()
        and os.access(argv0, os.X_OK)
    ):
        return [str(argv0), "sync", "--quiet"]
    found = shutil.which("colo")
    if found:
        return [found, "sync", "--quiet"]
    return [sys.executable, "-m", "colophon.cli", "sync", "--quiet"]


def spawn_background_sync() -> None:
    if not default_remote_url():
        return
    if not get_bool_setting("auto_sync", "COLOPHON_AUTO_SYNC", default=True):
        return
    stderr_target = None if os.environ.get("COLOPHON_DEBUG") == "1" else subprocess.DEVNULL
    with contextlib.suppress(OSError):
        subprocess.Popen(
            _background_sync_cmd(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=stderr_target,
            start_new_session=True,
        )
