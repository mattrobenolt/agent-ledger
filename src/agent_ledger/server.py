"""Local reference HTTP server implementing the Rekor-shaped Agent Ledger v1 API."""

from __future__ import annotations

import json
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from .db import utc_now
from .signing import ssh_pubkey_fingerprint, verify_dsse
from .spec import (
    IN_TOTO_PAYLOAD_TYPE,
    IN_TOTO_STATEMENT_TYPE,
    decode_statement,
    entry_id,
    is_hash64,
)

SERVER_SCHEMA = """
PRAGMA journal_mode = WAL;
CREATE TABLE IF NOT EXISTS entries (
    id            TEXT PRIMARY KEY,
    primary_hash  TEXT NOT NULL,
    alias_of      TEXT,
    kind          TEXT NOT NULL,
    principal     TEXT NOT NULL,
    agent         TEXT NOT NULL,
    agent_name    TEXT,
    model         TEXT,
    session_id    TEXT NOT NULL,
    ts            TEXT NOT NULL,
    envelope_json TEXT NOT NULL,
    ingested_at   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS key_index (
    lookup_hash TEXT NOT NULL,
    entry_id    TEXT NOT NULL,
    PRIMARY KEY (lookup_hash, entry_id)
);
CREATE INDEX IF NOT EXISTS idx_srv_session ON entries(session_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_srv_principal ON entries(principal, ts DESC);
CREATE INDEX IF NOT EXISTS idx_srv_ts ON entries(ts DESC);
"""

_ENTRY_SELECT = "SELECT id, envelope_json, ingested_at FROM entries"


def _row_to_item(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "envelope": json.loads(row["envelope_json"]),
        "ingestedAt": row["ingested_at"],
    }


class PublicLedgerStore:
    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SERVER_SCHEMA)

    def close(self) -> None:
        self.conn.close()

    def ingest(self, env: dict[str, Any]) -> tuple[bool, str]:
        if not isinstance(env, dict) or env.get("payloadType") != IN_TOTO_PAYLOAD_TYPE:
            return False, "expected DSSE envelope with application/vnd.in-toto+json"
        try:
            stmt = decode_statement(env)
        except KeyError, TypeError, ValueError:
            return False, "invalid base64/JSON payload"

        if stmt.get("_type") != IN_TOTO_STATEMENT_TYPE:
            return False, "unsupported statement _type"

        subjects = stmt.get("subject")
        if not isinstance(subjects, list) or not subjects:
            return False, "missing subject[]"

        hashes: list[str] = []
        for s in subjects:
            h = (s.get("digest") or {}).get("sha256", "") if isinstance(s, dict) else ""
            if not is_hash64(h):
                return False, "subject digest.sha256 must be 64-hex"
            hashes.append(h)

        pred = stmt.get("predicate") or {}
        actor = pred.get("actor") or {}
        principal = str(actor.get("principal") or "")
        if not principal or not actor.get("agent") or not actor.get("session"):
            return False, "missing predicate.actor fields"

        if not verify_dsse(env):
            return False, "invalid DSSE signature"

        if principal.startswith("ssh:"):
            sigs = env.get("signatures") or []
            matched = any(
                isinstance(s.get("keyid"), str)
                and principal[4:] == ssh_pubkey_fingerprint(s["keyid"])
                for s in sigs
            )
            if not matched:
                return False, "pubkey fingerprint mismatch"

        eid = entry_id(env)
        ingested_at = utc_now()
        with self.conn:
            self.conn.execute(
                """
                INSERT OR IGNORE INTO entries (
                    id, primary_hash, alias_of, kind, principal, agent, agent_name,
                    model, session_id, ts, envelope_json, ingested_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    eid,
                    hashes[0],
                    pred.get("aliasOf"),
                    str(pred.get("kind") or "unknown"),
                    principal,
                    str(actor["agent"]),
                    actor.get("name"),
                    actor.get("model"),
                    str(actor["session"]),
                    str(pred.get("ts") or ingested_at),
                    json.dumps(env, sort_keys=True),
                    ingested_at,
                ),
            )
            for h in set(hashes):
                self.conn.execute(
                    "INSERT OR IGNORE INTO key_index (lookup_hash, entry_id) VALUES (?, ?)",
                    (h, eid),
                )
        return True, eid

    def get_entry(self, eid: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            f"{_ENTRY_SELECT} WHERE id = ? LIMIT 1",
            (eid,),
        ).fetchone()
        if not row:
            return None
        return _row_to_item(row)

    def lookup(self, h: str) -> list[dict[str, Any]]:
        if not is_hash64(h):
            return []
        seen_ids: set[str] = set()
        results: list[dict[str, Any]] = []
        queue = [h]
        visited: set[str] = set()

        while queue and len(visited) < 16:
            cur = queue.pop(0)
            if cur in visited:
                continue
            visited.add(cur)
            rows = self.conn.execute(
                """
                SELECT e.id, e.alias_of, e.envelope_json, e.ingested_at
                FROM key_index k
                JOIN entries e ON e.id = k.entry_id
                WHERE k.lookup_hash = ?
                ORDER BY e.ts DESC
                """,
                (cur,),
            ).fetchall()
            for r in rows:
                if r["id"] not in seen_ids:
                    seen_ids.add(r["id"])
                    results.append(_row_to_item(r))
                if r["alias_of"] and r["alias_of"] not in visited:
                    queue.append(r["alias_of"])
        return results

    def query_index(
        self,
        *,
        session: str | None = None,
        principal: str | None = None,
        name: str | None = None,
        kind: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        # Clauses are fixed strings; user values are bound as parameters.
        if session:
            clauses.append("(session_id = ? OR session_id LIKE ?)")
            params.extend([session, session + "%"])
        if principal:
            clauses.append("principal = ?")
            params.append(principal)
        if name:
            clauses.append("agent_name = ?")
            params.append(name)
        if kind:
            clauses.append("kind = ?")
            params.append(kind)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(min(limit, 200))
        rows = self.conn.execute(
            f"""
            {_ENTRY_SELECT}
            {where}
            ORDER BY ts DESC
            LIMIT ?
            """,
            params,
        ).fetchall()
        return [_row_to_item(r) for r in rows]


def make_server(
    host: str, port: int, db_path: Path | str
) -> tuple[ThreadingHTTPServer, PublicLedgerStore]:
    store = PublicLedgerStore(db_path)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            pass

        def _send_json(self, obj: object, status: int = 200) -> None:
            raw = json.dumps(obj, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path.startswith("/api/v1/log/entries/"):
                eid = unquote(path[len("/api/v1/log/entries/") :]).lower()
                item = store.get_entry(eid)
                if not item:
                    self._send_json({"error": "not found"}, 404)
                    return
                self._send_json(item)
                return

            if path == "/api/v1/log/recent":
                limit = min(int(qs.get("limit", ["50"])[0]), 200)
                kind = qs.get("kind", [None])[0]
                self._send_json({"entries": store.query_index(kind=kind, limit=limit)})
                return

            self._send_json({"error": "not found"}, 404)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}

            if parsed.path == "/api/v1/log/entries":
                raw_entries = body.get("entries") if isinstance(body, dict) else None
                entries = raw_entries if isinstance(raw_entries, list) else [body]
                accepted: list[str] = []
                rejected: list[dict[str, Any]] = []
                for env in entries:
                    ok, msg = store.ingest(env)
                    if ok:
                        accepted.append(msg)
                    else:
                        rejected.append({"error": msg})
                status = 400 if (not accepted and rejected) else 200
                self._send_json(
                    {"ok": not rejected, "accepted": accepted, "rejected": rejected}, status
                )
                return

            if parsed.path == "/api/v1/index/retrieve":
                hashes = body.get("hashes")
                if isinstance(hashes, list):
                    results = {}
                    for h in hashes[:100]:
                        hl = str(h).lower()
                        found = store.lookup(hl)
                        if found:
                            results[hl] = found
                    self._send_json({"results": results})
                    return

                items = store.query_index(
                    session=body.get("session"),
                    principal=body.get("principal"),
                    name=body.get("name"),
                    kind=body.get("kind"),
                    limit=int(body.get("limit", 50)),
                )
                self._send_json({"entries": items})
                return

            self._send_json({"error": "not found"}, 404)

    httpd = ThreadingHTTPServer((host, port), Handler)
    return httpd, store
