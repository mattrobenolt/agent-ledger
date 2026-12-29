"""SQLite storage for the local agent attribution ledger."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
from typing import Any

from .context import AgentContext
from .spec import git_commit_uri, github_subject_uri, subject_hash

SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS sessions (
    session_id      TEXT PRIMARY KEY,
    agent           TEXT NOT NULL,
    agent_name      TEXT,
    model           TEXT,
    provider        TEXT,
    session_file    TEXT,
    host            TEXT,
    cwd             TEXT,
    first_seen_at   TEXT NOT NULL,
    last_seen_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS artifacts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    kind            TEXT NOT NULL,
    repo            TEXT NOT NULL,
    external_id     TEXT NOT NULL,
    subject_uri     TEXT,
    subject_hash    TEXT,
    url             TEXT,
    title           TEXT,
    branch          TEXT,
    patch_id        TEXT,
    alias_of_uri    TEXT,
    session_id      TEXT NOT NULL REFERENCES sessions(session_id),
    metadata_json   TEXT,
    envelope_json   TEXT,
    synced_at       TEXT,
    created_at      TEXT NOT NULL,
    UNIQUE(kind, repo, external_id)
);

CREATE INDEX IF NOT EXISTS idx_artifacts_session ON artifacts(session_id);
CREATE INDEX IF NOT EXISTS idx_artifacts_external ON artifacts(external_id);
CREATE INDEX IF NOT EXISTS idx_artifacts_repo_kind ON artifacts(repo, kind);
CREATE INDEX IF NOT EXISTS idx_artifacts_patch_id ON artifacts(patch_id) WHERE patch_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_artifacts_subject_hash ON artifacts(subject_hash) WHERE subject_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_artifacts_created ON artifacts(created_at DESC);

CREATE TABLE IF NOT EXISTS commit_aliases (
    old_sha         TEXT NOT NULL,
    new_sha         TEXT NOT NULL,
    repo            TEXT NOT NULL,
    reason          TEXT,
    created_at      TEXT NOT NULL,
    PRIMARY KEY (old_sha, new_sha)
);

CREATE INDEX IF NOT EXISTS idx_aliases_new_sha ON commit_aliases(new_sha);
"""


def default_db_path() -> Path:
    override = os.environ.get("AGENT_LEDGER_DB")
    if override:
        return Path(override).expanduser()
    xdg_data = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg_data).expanduser() if xdg_data else Path.home() / ".local" / "share"
    return base / "agent-ledger" / "ledger.db"


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _derive_subject_uri(kind: str, repo: str, external_id: str, subject_uri: str | None) -> str:
    if subject_uri:
        return subject_uri
    if kind == "commit":
        return git_commit_uri(external_id)
    if kind in ("pr", "issue", "comment", "review"):
        return github_subject_uri(kind, repo, external_id)
    return f"{kind}:{repo}:{external_id}"


class LedgerDB:
    def __init__(self, path: Path | str | None = None) -> None:
        self.path = Path(path) if path is not None else default_db_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path), timeout=5.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self._migrate()

    def _migrate(self) -> None:
        cols = {row["name"] for row in self.conn.execute("PRAGMA table_info(artifacts)").fetchall()}
        migrations = {
            "subject_uri": "ALTER TABLE artifacts ADD COLUMN subject_uri TEXT",
            "subject_hash": "ALTER TABLE artifacts ADD COLUMN subject_hash TEXT",
            "alias_of_uri": "ALTER TABLE artifacts ADD COLUMN alias_of_uri TEXT",
            "envelope_json": "ALTER TABLE artifacts ADD COLUMN envelope_json TEXT",
            "synced_at": "ALTER TABLE artifacts ADD COLUMN synced_at TEXT",
        }
        for col, ddl in migrations.items():
            if col not in cols:
                self.conn.execute(ddl)

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "LedgerDB":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def upsert_session(self, ctx: AgentContext) -> None:
        now = utc_now()
        self.conn.execute(
            """
            INSERT INTO sessions (
                session_id, agent, agent_name, model, provider,
                session_file, host, cwd, first_seen_at, last_seen_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(session_id) DO UPDATE SET
                agent_name   = COALESCE(excluded.agent_name, sessions.agent_name),
                model        = COALESCE(excluded.model, sessions.model),
                provider     = COALESCE(excluded.provider, sessions.provider),
                session_file = COALESCE(excluded.session_file, sessions.session_file),
                last_seen_at = excluded.last_seen_at
            """,
            (
                ctx.session_id,
                ctx.agent,
                ctx.agent_name,
                ctx.model,
                ctx.provider,
                ctx.session_file,
                ctx.host,
                ctx.cwd,
                now,
                now,
            ),
        )

    def record_artifact(
        self,
        ctx: AgentContext,
        *,
        kind: str,
        repo: str,
        external_id: str,
        subject_uri: str | None = None,
        url: str | None = None,
        title: str | None = None,
        branch: str | None = None,
        patch_id: str | None = None,
        alias_of_uri: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> int:
        now = utc_now()
        s_uri = _derive_subject_uri(kind, repo, external_id, subject_uri)
        s_hash = subject_hash(s_uri)
        meta_json = json.dumps(metadata, sort_keys=True) if metadata else None
        with self.conn:
            self.upsert_session(ctx)
            cur = self.conn.execute(
                """
                INSERT INTO artifacts (
                    kind, repo, external_id, subject_uri, subject_hash,
                    url, title, branch, patch_id, alias_of_uri,
                    session_id, metadata_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(kind, repo, external_id) DO UPDATE SET
                    subject_uri   = COALESCE(excluded.subject_uri, artifacts.subject_uri),
                    subject_hash  = COALESCE(excluded.subject_hash, artifacts.subject_hash),
                    url           = COALESCE(excluded.url, artifacts.url),
                    title         = COALESCE(excluded.title, artifacts.title),
                    branch        = COALESCE(excluded.branch, artifacts.branch),
                    patch_id      = COALESCE(excluded.patch_id, artifacts.patch_id),
                    alias_of_uri  = COALESCE(excluded.alias_of_uri, artifacts.alias_of_uri),
                    metadata_json = COALESCE(excluded.metadata_json, artifacts.metadata_json)
                """,
                (
                    kind,
                    repo,
                    external_id,
                    s_uri,
                    s_hash,
                    url,
                    title,
                    branch,
                    patch_id,
                    alias_of_uri,
                    ctx.session_id,
                    meta_json,
                    now,
                ),
            )
            return int(cur.lastrowid or 0)

    def record_commit_alias(
        self,
        *,
        old_sha: str,
        new_sha: str,
        repo: str,
        reason: str = "rewrite",
    ) -> None:
        if not old_sha or not new_sha or old_sha == new_sha:
            return
        with self.conn:
            self.conn.execute(
                """
                INSERT OR IGNORE INTO commit_aliases (old_sha, new_sha, repo, reason, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (old_sha, new_sha, repo, reason, utc_now()),
            )
            self.conn.execute(
                """
                UPDATE artifacts SET alias_of_uri = ?
                WHERE kind = 'commit' AND external_id = ? AND alias_of_uri IS NULL
                """,
                (git_commit_uri(old_sha), new_sha),
            )

    def pending_sync(self, *, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT a.*, s.agent, s.agent_name, s.model, s.provider, s.session_file, s.host
            FROM artifacts a
            JOIN sessions s ON s.session_id = a.session_id
            WHERE a.synced_at IS NULL
            ORDER BY a.created_at ASC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]

    def mark_synced(self, artifact_id: int, envelope: dict[str, Any]) -> None:
        with self.conn:
            self.conn.execute(
                "UPDATE artifacts SET envelope_json = ?, synced_at = ? WHERE id = ?",
                (json.dumps(envelope, sort_keys=True), utc_now(), artifact_id),
            )

    def lookup_by_hash(self, s_hash: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT a.*, s.agent, s.agent_name, s.model, s.provider, s.session_file, s.host
            FROM artifacts a
            JOIN sessions s ON s.session_id = a.session_id
            WHERE a.subject_hash = ?
            ORDER BY a.created_at DESC
            """,
            (s_hash,),
        ).fetchall()
        return [dict(r) for r in rows]

    def lookup_commit(self, sha: str, *, patch_id: str | None = None) -> dict[str, Any] | None:
        visited: set[str] = set()
        queue: list[tuple[str, str]] = [(sha, "direct")]

        while queue:
            cur, via = queue.pop(0)
            if cur in visited:
                continue
            visited.add(cur)

            if len(cur) < 40:
                row = self.conn.execute(
                    """
                    SELECT a.*, s.agent, s.agent_name, s.model, s.provider, s.session_file, s.host
                    FROM artifacts a
                    JOIN sessions s ON s.session_id = a.session_id
                    WHERE a.kind = 'commit' AND a.external_id LIKE ?
                    ORDER BY a.created_at DESC
                    LIMIT 1
                    """,
                    (cur + "%",),
                ).fetchone()
            else:
                row = self.conn.execute(
                    """
                    SELECT a.*, s.agent, s.agent_name, s.model, s.provider, s.session_file, s.host
                    FROM artifacts a
                    JOIN sessions s ON s.session_id = a.session_id
                    WHERE a.kind = 'commit' AND a.external_id = ?
                    LIMIT 1
                    """,
                    (cur,),
                ).fetchone()

            if row is not None:
                result = dict(row)
                result["resolved_via"] = via
                return result

            alias_rows = self.conn.execute(
                """
                SELECT old_sha, reason FROM commit_aliases
                WHERE new_sha = ? OR (? < 40 AND new_sha LIKE ?)
                """,
                (cur, len(cur), cur + "%"),
            ).fetchall()
            for arow in alias_rows:
                old_sha = arow["old_sha"]
                if old_sha not in visited:
                    queue.append((old_sha, f"alias:{arow['reason'] or 'rewrite'}"))

        if patch_id:
            row = self.conn.execute(
                """
                SELECT a.*, s.agent, s.agent_name, s.model, s.provider, s.session_file, s.host
                FROM artifacts a
                JOIN sessions s ON s.session_id = a.session_id
                WHERE a.kind = 'commit' AND a.patch_id = ?
                ORDER BY a.created_at DESC
                LIMIT 1
                """,
                (patch_id,),
            ).fetchone()
            if row is not None:
                result = dict(row)
                result["resolved_via"] = "patch_id"
                return result

        return None

    def lookup_github(self, *, repo: str | None = None, ref: str | None = None, url: str | None = None) -> list[dict[str, Any]]:
        if url:
            rows = self.conn.execute(
                """
                SELECT a.*, s.agent, s.agent_name, s.model, s.provider, s.session_file, s.host
                FROM artifacts a
                JOIN sessions s ON s.session_id = a.session_id
                WHERE a.url = ?
                ORDER BY a.created_at DESC
                """,
                (url,),
            ).fetchall()
            if rows:
                return [dict(r) for r in rows]

        if repo and ref:
            rows = self.conn.execute(
                """
                SELECT a.*, s.agent, s.agent_name, s.model, s.provider, s.session_file, s.host
                FROM artifacts a
                JOIN sessions s ON s.session_id = a.session_id
                WHERE a.repo = ? AND (a.external_id = ? OR a.external_id = ?)
                ORDER BY a.created_at DESC
                """,
                (repo, ref, f"#{ref.lstrip('#')}"),
            ).fetchall()
            return [dict(r) for r in rows]

        return []

    def session_artifacts(self, session_id: str) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        srow = self.conn.execute(
            "SELECT * FROM sessions WHERE session_id = ? OR session_id LIKE ? ORDER BY last_seen_at DESC LIMIT 1",
            (session_id, session_id + "%"),
        ).fetchone()
        if srow is None:
            return None, []
        arows = self.conn.execute(
            "SELECT * FROM artifacts WHERE session_id = ? ORDER BY created_at DESC",
            (srow["session_id"],),
        ).fetchall()
        return dict(srow), [dict(r) for r in arows]

    def recent_artifacts(
        self,
        *,
        kind: str | None = None,
        repo: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if kind:
            clauses.append("a.kind = ?")
            params.append(kind)
        if repo:
            clauses.append("a.repo LIKE ?")
            params.append(f"%{repo}%")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        rows = self.conn.execute(
            f"""
            SELECT a.*, s.agent, s.agent_name, s.model, s.provider, s.session_file, s.host
            FROM artifacts a
            JOIN sessions s ON s.session_id = a.session_id
            {where}
            ORDER BY a.created_at DESC
            LIMIT ?
            """,
            params,
        ).fetchall()
        return [dict(r) for r in rows]

    def list_sessions(self, *, limit: int = 20) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT s.*,
                   COUNT(a.id) AS artifact_count,
                   SUM(CASE WHEN a.kind = 'commit' THEN 1 ELSE 0 END) AS commits,
                   SUM(CASE WHEN a.kind = 'pr' THEN 1 ELSE 0 END) AS prs,
                   SUM(CASE WHEN a.kind = 'issue' THEN 1 ELSE 0 END) AS issues
            FROM sessions s
            LEFT JOIN artifacts a ON a.session_id = s.session_id
            GROUP BY s.session_id
            ORDER BY s.last_seen_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]
