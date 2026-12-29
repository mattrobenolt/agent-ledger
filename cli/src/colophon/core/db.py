"""Local SQLite DSSE outbox & cache (mirrors the opaque public Cloudflare DO schema)."""

from __future__ import annotations

import json
import os
import sqlite3
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Self

from .signing import ssh_pubkey_fingerprint
from .spec import decode_statement, entry_id, is_hash64

SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS entries (
    id            TEXT PRIMARY KEY,
    primary_hash  TEXT NOT NULL,
    alias_of      TEXT,
    signer        TEXT NOT NULL,
    session_id    TEXT NOT NULL,
    ts            TEXT NOT NULL,
    envelope_json TEXT NOT NULL,
    synced_at     TEXT
);

CREATE TABLE IF NOT EXISTS key_index (
    lookup_hash TEXT NOT NULL,
    entry_id    TEXT NOT NULL,
    PRIMARY KEY (lookup_hash, entry_id)
);

CREATE INDEX IF NOT EXISTS idx_entries_session ON entries(session_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_entries_signer ON entries(signer, ts DESC);
CREATE INDEX IF NOT EXISTS idx_entries_ts ON entries(ts DESC);
CREATE INDEX IF NOT EXISTS idx_entries_unsynced ON entries(ts ASC) WHERE synced_at IS NULL;
"""


def default_db_path() -> Path:
    override = os.environ.get("COLOPHON_DB")
    if override:
        return Path(override).expanduser()
    xdg_state = os.environ.get("XDG_STATE_HOME")
    base = Path(xdg_state).expanduser() if xdg_state else Path.home() / ".local" / "state"
    return base / "colo" / "ledger.db"


def utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _signer_fingerprint(envelope: dict[str, Any]) -> str:
    sigs = envelope.get("signatures") or []
    for s in sigs:
        keyid = s.get("keyid") if isinstance(s, dict) else None
        if isinstance(keyid, str) and keyid.strip():
            try:
                return ssh_pubkey_fingerprint(keyid)
            except ValueError:
                return keyid
    return "unknown"


def _row_to_entry(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "envelope": json.loads(row["envelope_json"]),
        "synced_at": row["synced_at"],
    }


class LedgerDB:
    def __init__(self, path: Path | str | None = None) -> None:
        self.path = Path(path) if path is not None else default_db_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path), timeout=5.0)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.execute("PRAGMA busy_timeout = 5000")
        for attempt in range(5):
            try:
                # If an older pre-opaque entries table exists, drop and recreate (local cache only).
                cols = {
                    row["name"]
                    for row in self.conn.execute("PRAGMA table_info(entries)").fetchall()
                }
                if cols and "signer" not in cols:
                    self.conn.executescript(
                        "DROP TABLE IF EXISTS key_index; DROP TABLE IF EXISTS entries;"
                    )
                self.conn.executescript(SCHEMA)
            except sqlite3.OperationalError:
                if attempt == 4:
                    raise
                time.sleep(0.05 * (attempt + 1))
            else:
                return

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def put_entry(
        self,
        envelope: dict[str, Any],
        *,
        synced: bool = False,
        local_session_id: str | None = None,
    ) -> str:
        stmt = decode_statement(envelope)
        subjects = stmt.get("subject") or []
        hashes = [
            str((s.get("digest") or {}).get("sha256", "")).lower()
            for s in subjects
            if isinstance(s, dict)
        ]
        hashes = [h for h in hashes if is_hash64(h)]
        if not hashes:
            raise ValueError("DSSE statement has no valid sha256 subject digests")

        pred = stmt.get("predicate") or {}
        session_id = str(
            pred.get("session")
            or (pred.get("actor") or {}).get("session")
            or local_session_id
            or ""
        )
        signer = _signer_fingerprint(envelope)
        eid = entry_id(envelope)
        synced_at = utc_now() if synced else None

        with self.conn:
            self.conn.execute(
                """
                INSERT INTO entries (
                    id, primary_hash, alias_of, signer, session_id, ts, envelope_json, synced_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    synced_at = COALESCE(entries.synced_at, excluded.synced_at)
                """,
                (
                    eid,
                    hashes[0],
                    pred.get("aliasOf"),
                    signer,
                    session_id,
                    str(pred.get("ts") or utc_now()),
                    json.dumps(envelope, sort_keys=True),
                    synced_at,
                ),
            )
            for h in set(hashes):
                self.conn.execute(
                    "INSERT OR IGNORE INTO key_index (lookup_hash, entry_id) VALUES (?, ?)",
                    (h, eid),
                )
        return eid

    def lookup_hash(self, lookup_hash: str) -> list[dict[str, Any]]:
        """Direct matches only — clients traverse same-signer relations explicitly."""
        h = lookup_hash.lower()
        if not is_hash64(h):
            return []
        rows = self.conn.execute(
            """
            SELECT e.id, e.envelope_json, e.synced_at
            FROM key_index k
            JOIN entries e ON e.id = k.entry_id
            WHERE k.lookup_hash = ?
            ORDER BY e.ts DESC
            """,
            (h,),
        ).fetchall()
        return [_row_to_entry(r) for r in rows]

    def pending_sync(self, *, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT id, envelope_json, synced_at FROM entries WHERE synced_at IS NULL "
            "ORDER BY ts ASC LIMIT ?",
            (limit,),
        ).fetchall()
        return [_row_to_entry(r) for r in rows]

    def mark_synced(self, eid: str) -> None:
        with self.conn:
            self.conn.execute("UPDATE entries SET synced_at = ? WHERE id = ?", (utc_now(), eid))

    def by_session(self, session_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT id, envelope_json, synced_at FROM entries "
            "WHERE session_id = ? OR session_id LIKE ? OR session_id LIKE ? "
            "ORDER BY ts DESC LIMIT ?",
            (session_id, session_id + "%", "%" + session_id, limit),
        ).fetchall()
        return [_row_to_entry(r) for r in rows]

    def recent(self, *, limit: int = 20) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT id, envelope_json, synced_at FROM entries ORDER BY ts DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [_row_to_entry(r) for r in rows]

    def list_sessions(self, *, limit: int = 20) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT session_id, MAX(signer) AS signer,
                   MIN(ts) AS first_seen_at, MAX(ts) AS last_seen_at,
                   COUNT(*) AS entry_count
            FROM entries
            GROUP BY session_id
            ORDER BY last_seen_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]

    def cache_info(self) -> dict[str, Any]:
        row = self.conn.execute(
            """
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN synced_at IS NOT NULL THEN 1 ELSE 0 END) AS synced,
                   SUM(CASE WHEN synced_at IS NULL THEN 1 ELSE 0 END) AS unsynced,
                   MIN(ts) AS oldest_ts,
                   MAX(ts) AS newest_ts
            FROM entries
            """
        ).fetchone()
        size_bytes = self.path.stat().st_size if self.path.is_file() else 0
        return {
            "path": str(self.path),
            "size_bytes": size_bytes,
            "total": int(row["total"] or 0),
            "synced": int(row["synced"] or 0),
            "unsynced": int(row["unsynced"] or 0),
            "oldest_ts": row["oldest_ts"],
            "newest_ts": row["newest_ts"],
        }

    def prune_synced(self, *, before_iso: str, dry_run: bool = False) -> int:
        """Delete only already-synced cache rows older than `before_iso` (never unsynced outbox)."""
        rows = self.conn.execute(
            "SELECT id FROM entries WHERE synced_at IS NOT NULL AND ts < ?",
            (before_iso,),
        ).fetchall()
        ids = [r["id"] for r in rows]
        if not ids or dry_run:
            return len(ids)
        with self.conn:
            for eid in ids:
                self.conn.execute("DELETE FROM key_index WHERE entry_id = ?", (eid,))
                self.conn.execute("DELETE FROM entries WHERE id = ?", (eid,))
        self.conn.execute("VACUUM")
        return len(ids)
