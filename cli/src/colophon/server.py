"""Local reference HTTP server implementing the opaque Rekor-shaped Colophon v1 API."""

from __future__ import annotations

import json
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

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
    signer        TEXT NOT NULL,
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
CREATE INDEX IF NOT EXISTS idx_srv_signer ON entries(signer, ts DESC);
CREATE INDEX IF NOT EXISTS idx_srv_ts ON entries(ts DESC);
"""


def _row_to_item(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "envelope": json.loads(row["envelope_json"]),
        "ingestedAt": row["ingested_at"],
    }


def _signer_fp(env: dict[str, Any]) -> str:
    for sig in env.get("signatures") or []:
        keyid = sig.get("keyid") if isinstance(sig, dict) else None
        if isinstance(keyid, str) and keyid.strip():
            return ssh_pubkey_fingerprint(keyid)
    return "unknown"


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
        except Exception:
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
        if not pred.get("ts"):
            return False, "missing predicate.ts"
        session_id = str(pred.get("session") or (pred.get("actor") or {}).get("session") or "")

        if not verify_dsse(env):
            return False, "invalid DSSE signature"

        eid = entry_id(env)
        ingested_at = utc_now()
        with self.conn:
            self.conn.execute(
                """
                INSERT OR IGNORE INTO entries (
                    id, primary_hash, alias_of, signer, session_id, ts, envelope_json, ingested_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    eid,
                    hashes[0],
                    pred.get("aliasOf"),
                    _signer_fp(env),
                    session_id,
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

    def get_entry(self, eid: str) -> tuple[dict[str, Any] | None, str | None]:
        if not (12 <= len(eid) <= 64 and all(c in "0123456789abcdef" for c in eid)):
            return None, "invalid"
        if len(eid) == 64:
            rows = self.conn.execute(
                "SELECT id, envelope_json, ingested_at FROM entries WHERE id = ? LIMIT 1",
                (eid,),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT id, envelope_json, ingested_at FROM entries WHERE id LIKE ? LIMIT 2",
                (eid + "%",),
            ).fetchall()
        if len(rows) > 1:
            return None, "ambiguous"
        if not rows:
            return None, "not_found"
        return _row_to_item(rows[0]), None

    def lookup(self, h: str) -> list[dict[str, Any]]:
        """Direct matches only — no server-side relation traversal."""
        if not is_hash64(h):
            return []
        rows = self.conn.execute(
            """
            SELECT e.id, e.envelope_json, e.ingested_at
            FROM key_index k
            JOIN entries e ON e.id = k.entry_id
            WHERE k.lookup_hash = ?
            ORDER BY e.ts DESC
            """,
            (h,),
        ).fetchall()
        return [_row_to_item(r) for r in rows]

    def query_session(self, session: str, *, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT id, envelope_json, ingested_at FROM entries "
            "WHERE session_id = ? OR session_id LIKE ? OR session_id LIKE ? "
            "ORDER BY ts DESC LIMIT ?",
            (session, session + "%", "%" + session, min(limit, 200)),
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
            path = urlparse(self.path).path

            if path.startswith("/api/v1/log/entries/"):
                eid = unquote(path.removeprefix("/api/v1/log/entries/")).lower()
                item, err = store.get_entry(eid)
                if err == "invalid":
                    self._send_json(
                        {"error": "entry id must be 12..64 lowercase hex characters"}, 400
                    )
                    return
                if err == "ambiguous":
                    self._send_json(
                        {"error": "ambiguous entry id prefix; provide more characters"}, 409
                    )
                    return
                if not item:
                    self._send_json({"error": "not found"}, 404)
                    return
                self._send_json(item)
                return

            if path == "/api/v1/log/recent":
                self._send_json(
                    {"error": "public feed disabled; use POST /api/v1/index/retrieve"}, 404
                )
                return

            self._send_json({"error": "not found"}, 404)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}

            if parsed.path == "/api/v1/log/entries":
                raw_entries = (
                    body["entries"]
                    if isinstance(body, dict) and isinstance(body.get("entries"), list)
                    else [body]
                )
                accepted: list[str] = []
                rejected: list[dict[str, Any]] = []
                for env in raw_entries:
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
                if isinstance(hashes, list) and len(hashes) > 0:
                    results = {}
                    for h in hashes[:100]:
                        hl = str(h).lower()
                        found = store.lookup(hl)
                        if found:
                            results[hl] = found
                    self._send_json({"results": results})
                    return

                session = body.get("session")
                if isinstance(session, str) and session.strip():
                    items = store.query_session(session.strip(), limit=int(body.get("limit", 50)))
                    self._send_json({"entries": items})
                    return

                self._send_json({"error": "must provide non-empty hashes[] or session"}, 400)
                return

            self._send_json({"error": "not found"}, 404)

    httpd = ThreadingHTTPServer((host, port), Handler)
    return httpd, store
