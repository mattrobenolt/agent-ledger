"""Click CLI for Colophon (protocol commands + tool-specific subgroups like `colo git`)."""

from __future__ import annotations

import json
import os
import shutil
import stat
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import click

from .core.config import (
    KNOWN_KEYS,
    default_config_path,
    load_config,
    parse_config_value,
    save_config,
)
from .core.context import AgentContext, detect_context
from .core.db import LedgerDB, default_db_path
from .core.enrich import normalize_entry
from .core.models import SCHEMA_MODELS
from .core.record import record_attestation
from .core.seal import (
    add_recipient,
    default_recipients_path,
    default_seal_key_path,
    generate_seal_key,
    read_seal_public_key,
    remove_recipient,
    resolve_recipients,
)
from .core.server import make_server
from .core.signing import (
    check_key_policy,
    read_pubkey_line,
    resolve_signing_key,
    ssh_pubkey_fingerprint,
)
from .core.spec import decode_statement, subject_hash
from .core.sync import (
    default_remote_url,
    remote_get_entry,
    remote_info,
    remote_lookup,
    remote_session,
    sync_pending,
    verify_entry_offline,
)
from .core.util import debug, default_shims_dir
from .modules import ARTIFACT_MODULES, build_open_command, resolve_target
from .modules.git import render_shim as render_git_shim
from .modules.git import shim_main as git_shim_main
from .modules.github import fetch_github_pubkeys
from .modules.github import render_shim as render_gh_shim
from .modules.github import shim_main as gh_shim_main
from .modules.pi import find_pi_session_file
from .modules.pi_roam import open_command as pi_roam_open_command
from .render import (
    console,
    render_doctor,
    render_inspect,
    render_session_tree,
    render_who,
    short_session,
)
from .watch import default_watch_state_path, run_watch_loop


def _follow_same_signer_relations(
    records: list[dict[str, Any]],
    db: LedgerDB,
    remote: str | None,
    *,
    max_depth: int = 4,
    public_only: bool = False,
) -> None:
    """Client-side same-signer traversal of predicate.relations[] with cycle & depth bounds."""
    for rec in records:
        rels = rec.get("relations")
        if not isinstance(rels, list) or not rels:
            continue
        signer = rec["signer"]
        visited_hashes: set[str] = {str(rec.get("subject") or "")}
        frontier: list[tuple[str, str, int]] = [
            (str(r["type"]), str(r["digest"]), 1)
            for r in rels
            if isinstance(r, dict) and r.get("type") and r.get("digest")
        ]
        related: list[dict[str, Any]] = []
        seen_ids: set[str] = {str(rec["id"])}

        while frontier:
            rel_type, digest, depth = frontier.pop(0)
            if depth > max_depth or digest in visited_hashes:
                continue
            visited_hashes.add(digest)

            found = db.lookup_hash(digest)
            if not found and remote:
                try:
                    res_map = remote_lookup(remote, [digest])
                    found = res_map.get(digest, [])
                    for e in found:
                        env = e.get("envelope")
                        if isinstance(env, dict):
                            db.put_entry(env, synced=True)
                except Exception as exc:
                    debug(f"relation lookup failed: {exc}")

            for e in found:
                norm = normalize_entry(e, source="relation", public_only=public_only)
                if not norm["verified"] or norm["signer"] != signer or norm["id"] in seen_ids:
                    continue
                seen_ids.add(norm["id"])
                related.append(
                    {
                        "relation": rel_type,
                        "id": norm["id"],
                        "subject": norm["subject"],
                        "session": norm["session"],
                        "ts": norm["ts"],
                        "verified": norm["verified"],
                    }
                )
                frontier.extend(
                    (str(child_rel["type"]), str(child_rel["digest"]), depth + 1)
                    for child_rel in (norm.get("relations") or [])
                    if isinstance(child_rel, dict) and child_rel.get("digest")
                )

        if related:
            rec["related"] = related


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
def main() -> None:
    """Colophon — cryptographic provenance for AI-authored work."""


@main.command()
@click.argument("target")
@click.option("--remote", default=None, help="Remote Colophon URL (default: $COLOPHON_REMOTE).")
@click.option("--remote-only", is_flag=True, help="Bypass local cache and query remote directly.")
@click.option(
    "--public",
    "public_only",
    is_flag=True,
    help="Simulate an external viewer (remote only, no local unseal/pi/allowed_signers).",
)
@click.option("--include-envelope", is_flag=True, help="Include raw DSSE envelope in --json.")
@click.option("--raw", is_flag=True, help="Print raw DSSE envelope + decoded statement only.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def who(
    target: str,
    remote: str | None,
    remote_only: bool,
    public_only: bool,
    include_envelope: bool,
    raw: bool,
    as_json: bool,
) -> None:
    """Look up provenance for a commit, GitHub URL, owner/repo#num, URI, or digest."""
    remote_url = remote or default_remote_url()
    skip_cache = remote_only or public_only
    hashes, artifacts = resolve_target(target)

    if raw:
        raw_entries: list[dict[str, Any]] = []
        seen_raw: set[str] = set()
        with LedgerDB() as db:
            if not skip_cache:
                for h in hashes:
                    for entry in db.lookup_hash(h):
                        if entry["id"] not in seen_raw:
                            seen_raw.add(entry["id"])
                            raw_entries.append(
                                {
                                    "id": entry["id"],
                                    "envelope": entry["envelope"],
                                    "statement": decode_statement(entry["envelope"]),
                                }
                            )
            if not raw_entries and remote_url and hashes:
                res_map = remote_lookup(remote_url, hashes)
                for h in hashes:
                    for entry in res_map.get(h, []):
                        eid = str(entry.get("id", ""))
                        if eid and eid in seen_raw:
                            continue
                        if eid:
                            seen_raw.add(eid)
                        env = entry["envelope"]
                        raw_entries.append(
                            {
                                "id": eid,
                                "ingestedAt": entry.get("ingestedAt"),
                                "envelope": env,
                                "statement": decode_statement(env),
                            }
                        )
        click.echo(json.dumps(raw_entries, indent=2))
        raise SystemExit(0 if raw_entries else 1)

    records: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    with LedgerDB() as db:
        if not skip_cache:
            for h in hashes:
                for entry in db.lookup_hash(h):
                    if entry["id"] not in seen_ids:
                        seen_ids.add(entry["id"])
                        records.append(
                            normalize_entry(
                                entry,
                                source="cache",
                                artifacts=artifacts,
                                include_envelope=include_envelope,
                                public_only=public_only,
                            )
                        )

        if not records and remote_url and hashes:
            try:
                res_map = remote_lookup(remote_url, hashes)
            except Exception as exc:
                debug(f"remote lookup failed: {exc}")
                res_map = {}

            for h in hashes:
                for entry in res_map.get(h, []):
                    eid = str(entry.get("id", ""))
                    if eid and eid in seen_ids:
                        continue
                    if eid:
                        seen_ids.add(eid)
                    env = entry.get("envelope")
                    if isinstance(env, dict) and not public_only:
                        db.put_entry(env, synced=True)
                    records.append(
                        normalize_entry(
                            entry,
                            source="remote",
                            artifacts=artifacts,
                            include_envelope=include_envelope,
                            public_only=public_only,
                        )
                    )

        if records:
            _follow_same_signer_relations(records, db, remote_url, public_only=public_only)

    if as_json:
        click.echo(json.dumps(records, indent=2))
        raise SystemExit(0 if records else 1)
    if not records:
        click.echo(f"No provenance record for {target}")
        raise SystemExit(1)

    render_who(target, records)


@main.command()
@click.argument("entry_ref")
@click.option("--remote", default=None, help="Remote Colophon URL.")
@click.option("--remote-only", is_flag=True, help="Bypass local cache.")
@click.option(
    "--public",
    "public_only",
    is_flag=True,
    help="Simulate an external viewer (remote only, no local unseal/pi/allowed_signers).",
)
@click.option("--include-envelope", is_flag=True, help="Include raw DSSE envelope in --json.")
@click.option("--raw", is_flag=True, help="Print raw DSSE envelope + decoded statement only.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def inspect(
    entry_ref: str,
    remote: str | None,
    remote_only: bool,
    public_only: bool,
    include_envelope: bool,
    raw: bool,
    as_json: bool,
) -> None:
    """Fetch an opaque entry by ID and enrich it locally (signer, pi session, git commit)."""
    p = Path(entry_ref)
    source = "file"
    entry: dict[str, Any] | None = None

    if p.exists():
        entry = json.loads(p.read_text(encoding="utf-8"))
    else:
        if not (remote_only or public_only):
            with LedgerDB() as db:
                row = db.conn.execute(
                    "SELECT id, envelope_json, synced_at FROM entries WHERE id = ? OR id LIKE ? "
                    "LIMIT 1",
                    (entry_ref.lower(), entry_ref.lower() + "%"),
                ).fetchone()
                if row:
                    entry = {
                        "id": row["id"],
                        "envelope": json.loads(row["envelope_json"]),
                        "synced_at": row["synced_at"],
                    }
                    source = "cache"
        if entry is None:
            remote_url = remote or default_remote_url()
            if not remote_url:
                raise click.ClickException("Entry not in local cache and remote is disabled.")
            entry = remote_get_entry(remote_url, entry_ref.lower())
            source = "remote"
            env = entry.get("envelope")
            if isinstance(env, dict) and not public_only:
                with LedgerDB() as db:
                    db.put_entry(env, synced=True)

    if raw:
        env = entry.get("envelope", entry)
        click.echo(
            json.dumps(
                {
                    "id": entry.get("id"),
                    "ingestedAt": entry.get("ingestedAt"),
                    "envelope": env,
                    "statement": decode_statement(env),
                },
                indent=2,
            )
        )
        return

    rec = normalize_entry(
        entry,
        source=source,
        include_envelope=include_envelope,
        deep_enrich=not public_only,
        public_only=public_only,
    )
    if as_json:
        click.echo(json.dumps(rec, indent=2))
        return

    render_inspect(rec)


def _parse_subject_pairs(values: tuple[str, ...], flag: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for raw in values:
        name, sep, uri = raw.partition("=")
        if not sep or not name.strip() or not uri.strip():
            raise click.ClickException(f"{flag} expects NAME=URI, got: {raw}")
        pairs.append((name.strip(), uri.strip()))
    return pairs


@main.command()
@click.argument("subject_uri")
@click.option("--alias-of", default=None, help="Previous canonical subject URI superseded by this.")
@click.option(
    "--alias",
    "aliases",
    multiple=True,
    help="Additional subject as NAME=URI (repeatable), e.g. locator=github:pr:o/r#1.",
)
@click.option(
    "--relation",
    "relation_pairs",
    multiple=True,
    help="Typed relation as TYPE=URI (repeatable), e.g. squashed_from=github:pr:o/r#1.",
)
@click.option("--ext", multiple=True, help="Extra key=value public metadata.")
@click.option("--signing-key", default=None, help="Path to SSH signing key.")
@click.option(
    "--seal/--no-seal",
    default=None,
    help="Encrypt session metadata with age/pyrage (default: on, or $COLOPHON_SEAL).",
)
@click.option("--session", default=None, help="Session ID (when outside an agent shell).")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def attest(
    subject_uri: str,
    alias_of: str | None,
    aliases: tuple[str, ...],
    relation_pairs: tuple[str, ...],
    ext: tuple[str, ...],
    signing_key: str | None,
    seal: bool | None,
    session: str | None,
    as_json: bool,
) -> None:
    """Sign and record a tool-agnostic provenance attestation."""
    ctx = detect_context()
    if ctx is None:
        if not session:
            raise click.ClickException(
                "No active agent session (pass --session or set PI_SESSION_ID)."
            )
        ctx = AgentContext(
            session_id=session,
            agent="manual",
            agent_name=None,
            model=None,
            provider=None,
            session_file=None,
            rex_block=os.environ.get("REX_BLOCK") or None,
            host=os.uname().nodename,
            cwd=str(Path.cwd()),
        )

    ext_map: dict[str, str] = {}
    for pair in ext:
        if "=" in pair:
            k, v = pair.split("=", 1)
            ext_map[k] = v

    alias_uris = _parse_subject_pairs(aliases, "--alias")
    relations = _parse_subject_pairs(relation_pairs, "--relation")
    if alias_of:
        relations.append(("supersedes", alias_of))

    eid = record_attestation(
        ctx,
        subject_uri=subject_uri,
        alias_uris=alias_uris or None,
        relations=relations or None,
        ext=ext_map or None,
        signing_key=Path(signing_key).expanduser() if signing_key else None,
        seal=seal,
    )
    s_hash = subject_hash(subject_uri)
    out = {"id": eid, "subject": s_hash, "session": ctx.session_id}
    if as_json:
        click.echo(json.dumps(out, indent=2))
    else:
        click.echo(
            f"recorded entry={eid[:12]} subject={s_hash[:16]}... session={ctx.session_id[:8]}"
        )


@main.command()
@click.option("--remote", default=None, help="Remote Colophon URL.")
@click.option("--limit", default=100, type=int, show_default=True)
@click.option("--quiet", is_flag=True, help="Suppress output (used by background sync).")
@click.option("--json", "as_json", is_flag=True)
def sync(remote: str | None, limit: int, quiet: bool, as_json: bool) -> None:
    """Flush unsynced DSSE entries from the local outbox to the remote store."""
    remote_url = remote or default_remote_url()
    if not remote_url:
        if not quiet:
            click.echo("colo: remote sync is disabled (pass --remote URL)", err=True)
        raise SystemExit(1)
    with LedgerDB() as db:
        stats = sync_pending(db, remote_url=remote_url, limit=limit)
    if as_json:
        click.echo(json.dumps(stats, indent=2))
    elif not quiet:
        click.echo(f"synced={stats['synced']} failed={stats['failed']}")
    raise SystemExit(0 if stats["failed"] == 0 else 1)


@main.command()
@click.argument("session_id")
@click.option("--remote", default=None, help="Remote Colophon URL.")
@click.option("--json", "as_json", is_flag=True)
def session(session_id: str, remote: str | None, as_json: bool) -> None:
    """List all entries recorded for a session ID."""
    remote_url = remote or default_remote_url()
    records: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    with LedgerDB() as db:
        for e in db.by_session(session_id):
            seen_ids.add(e["id"])
            records.append(normalize_entry(e, source="cache"))

        if (not records or remote) and remote_url:
            try:
                remote_entries = remote_session(remote_url, session_id)
            except Exception as exc:
                debug(f"remote session lookup failed: {exc}")
                remote_entries = []
            for e in remote_entries:
                eid = str(e.get("id", ""))
                if eid in seen_ids:
                    continue
                seen_ids.add(eid)
                env = e.get("envelope")
                if isinstance(env, dict):
                    db.put_entry(env, synced=True)
                records.append(normalize_entry(e, source="remote"))

    if as_json:
        click.echo(json.dumps({"session_id": session_id, "entries": records}, indent=2))
        raise SystemExit(0 if records else 1)
    if not records:
        click.echo(f"Unknown session: {session_id}")
        raise SystemExit(1)

    sid = str(records[0]["session"])
    click.echo(f"session:  {sid}")
    click.echo(f"signer:   {records[0]['signer']}")
    pi_log = find_pi_session_file(sid)
    if pi_log:
        click.echo(f"pi log:   {pi_log}")
    click.echo(f"entries ({len(records)}):")
    for r in records:
        click.echo(f"  {r['ts']}  entry={r['id'][:10]}  subject={str(r['subject'])[:16]}")


@main.command()
@click.option("--limit", default=20, type=int, show_default=True)
@click.option("--json", "as_json", is_flag=True)
def sessions(limit: int, as_json: bool) -> None:
    """List locally cached agent sessions."""
    with LedgerDB() as db:
        rows = db.list_sessions(limit=limit)
    if as_json:
        click.echo(json.dumps(rows, indent=2))
        return
    if not rows:
        click.echo("No sessions cached locally yet.")
        return
    for s in rows:
        click.echo(
            f"{s['last_seen_at']}  {short_session(str(s['session_id']))}  "
            f"entries={s['entry_count']}"
        )


@main.command()
@click.option("--limit", default=20, type=int, show_default=True)
@click.option("--json", "as_json", is_flag=True)
def recent(limit: int, as_json: bool) -> None:
    """List recent locally cached entries."""
    with LedgerDB() as db:
        entries = db.recent(limit=limit)
    records = [normalize_entry(e, source="cache") for e in entries]
    if as_json:
        click.echo(json.dumps(records, indent=2))
        return
    if not records:
        click.echo("No entries cached locally yet.")
        return
    for r in records:
        sid = short_session(str(r["session"])) if r.get("session") else "sealed"
        click.echo(f"{r['ts']}  entry={r['id'][:12]}  session={sid}")


@main.command()
@click.argument("entry_ref")
@click.option("--remote", default=None, help="Remote Colophon URL.")
@click.option("--github-user", default=None, help="Verify signing key belongs to this GitHub user.")
@click.option("--json", "as_json", is_flag=True)
def verify(entry_ref: str, remote: str | None, github_user: str | None, as_json: bool) -> None:
    """Independently verify a DSSE entry signature and optional GitHub key ownership."""
    p = Path(entry_ref)
    if p.exists():
        entry = json.loads(p.read_text(encoding="utf-8"))
    else:
        remote_url = remote or default_remote_url()
        if not remote_url:
            raise click.ClickException("Pass --remote URL or a local DSSE JSON file path.")
        entry = remote_get_entry(remote_url, entry_ref)

    github_pubkeys = fetch_github_pubkeys(github_user) if github_user else None
    core_result = verify_entry_offline(entry, identity=github_user, identity_pubkeys=github_pubkeys)
    result = {
        "ok": core_result["ok"],
        "id": core_result["id"],
        "id_ok": core_result["id_ok"],
        "sig_ok": core_result["sig_ok"],
        "signer": core_result["signer"],
        "session": core_result["session"],
        "github_user": github_user,
        "github_key_match": core_result["identity_key_match"],
        "ts": core_result["ts"],
    }
    if as_json:
        click.echo(json.dumps(result, indent=2))
    else:
        status_str = "VERIFIED" if result["ok"] else "FAILED"
        click.echo(f"{status_str}  entry={result['id']}")
        click.echo(f"  id_ok={result['id_ok']}  sig_ok={result['sig_ok']}")
        click.echo(f"  signer:  {result['signer']}")
        click.echo(f"  session: {result['session']}")
        if result["github_user"]:
            click.echo(f"  github:  {result['github_user']} (match={result['github_key_match']})")
    raise SystemExit(0 if result["ok"] else 1)


@main.command()
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8787, type=int, show_default=True)
@click.option("--db", default="~/.local/state/colophon/public-server.db", show_default=True)
def serve(host: str, port: int, db: str) -> None:
    """Run a local reference Colophon HTTP server."""
    db_path = Path(db).expanduser()
    httpd, store = make_server(host, port, db_path)
    click.echo(f"colo server listening on http://{host}:{port} (db={db_path})")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        store.close()


@main.command()
@click.argument("session_id", required=False, default=None)
@click.option("--remote", default=None, help="Remote Colophon URL.")
@click.option("--json", "as_json", is_flag=True)
def tree(session_id: str | None, remote: str | None, as_json: bool) -> None:
    """Render a provenance tree for a session (defaults to the most recent local session)."""
    with LedgerDB() as db:
        sid = session_id
        if not sid:
            recent_sessions = db.list_sessions(limit=1)
            if not recent_sessions:
                raise click.ClickException("No sessions cached locally yet.")
            sid = str(recent_sessions[0]["session_id"])

        entries = db.by_session(sid)
        records = [normalize_entry(e, source="cache", deep_enrich=True) for e in entries]

        remote_url = remote or default_remote_url()
        if (not records or remote) and remote_url:
            seen_ids = {r["id"] for r in records}
            try:
                for e in remote_session(remote_url, sid):
                    eid = str(e.get("id", ""))
                    if eid in seen_ids:
                        continue
                    seen_ids.add(eid)
                    env = e.get("envelope")
                    if isinstance(env, dict):
                        db.put_entry(env, synced=True)
                    records.append(normalize_entry(e, source="remote", deep_enrich=True))
            except Exception as exc:
                debug(f"remote tree lookup failed: {exc}")

    if not records:
        raise click.ClickException(f"Unknown session: {sid}")
    full_sid = str(records[0].get("session") or sid)
    if as_json:
        click.echo(json.dumps({"session_id": full_sid, "entries": records}, indent=2))
        return
    render_session_tree(full_sid, records)


@main.command()
@click.option("-R", "--repo", default=None, help="Repository (owner/repo).")
@click.option("-n", "--limit", default=30, type=int, show_default=True)
@click.option(
    "--interval", default=30, type=int, show_default=True, help="Poll interval (seconds)."
)
@click.option("--once", is_flag=True, help="Run a single poll pass and exit.")
@click.option("--remote", default=None, help="Remote Colophon URL.")
@click.option(
    "--state-file",
    default=None,
    help=f"Watch state JSON path (default: {default_watch_state_path()}).",
)
@click.option(
    "--on-event",
    default=None,
    help="Shell command to run on each event (COLOPHON_EVENT/URL/SESSION_ID/OPEN_CMD).",
)
@click.option("--json", "as_json", is_flag=True, help="Emit events as JSON.")
def watch(
    repo: str | None,
    limit: int,
    interval: int,
    once: bool,
    remote: str | None,
    state_file: str | None,
    on_event: str | None,
    as_json: bool,
) -> None:
    """Watch agent-authored GitHub PRs and issues for state changes to wake sessions."""
    s_path = Path(state_file).expanduser() if state_file else None

    def _emit(ev: dict[str, Any]) -> None:
        if as_json:
            return
        sid = short_session(str(ev.get("session") or "")) or "sealed"
        console.print(
            f"[green]{ev['event']}[/green]  #{ev['number']} {ev['title']}  "
            f"[cyan]session:{sid}[/cyan]  [dim]{ev['url']}[/dim]"
        )
        if ev.get("open_command"):
            console.print(f"  [dim]resume: {' '.join(ev['open_command'])}[/dim]")

    try:
        events = run_watch_loop(
            repo=repo,
            limit=limit,
            interval=interval,
            once=once,
            remote=remote,
            state_path=s_path,
            on_event=on_event,
            emit=_emit,
        )
    except KeyboardInterrupt:
        return
    if as_json:
        click.echo(json.dumps(events, indent=2))


@main.group("cache")
def cache_group() -> None:
    """Inspect or prune the local SQLite DSSE cache."""


@cache_group.command("info")
@click.option("--json", "as_json", is_flag=True)
def cache_info_cmd(as_json: bool) -> None:
    """Show local cache size, entry counts, and timestamp span."""
    with LedgerDB() as db:
        info = db.cache_info()
    if as_json:
        click.echo(json.dumps(info, indent=2))
        return
    kb = info["size_bytes"] / 1024
    console.print(
        f"[bold]{info['path']}[/bold]  ({kb:.1f} KiB)  "
        f"total={info['total']}  synced={info['synced']}  unsynced={info['unsynced']}"
    )
    if info["oldest_ts"]:
        console.print(f"  [dim]span: {info['oldest_ts']} .. {info['newest_ts']}[/dim]")


@cache_group.command("prune")
@click.option("--older-than", default=30, type=int, show_default=True, help="Days to retain.")
@click.option("--dry-run", is_flag=True, help="Count entries without deleting.")
@click.option("--json", "as_json", is_flag=True)
def cache_prune_cmd(older_than: int, dry_run: bool, as_json: bool) -> None:
    """Prune synced cache entries older than N days (never deletes unsynced outbox items)."""
    cutoff = (datetime.now(UTC) - timedelta(days=older_than)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with LedgerDB() as db:
        pruned = db.prune_synced(before_iso=cutoff, dry_run=dry_run)
    payload = {"pruned": pruned, "before": cutoff, "dry_run": dry_run}
    if as_json:
        click.echo(json.dumps(payload, indent=2))
        return
    verb = "would prune" if dry_run else "pruned"
    click.echo(f"{verb} {pruned} synced cache entry/entries older than {cutoff}")


@main.group("config")
def config_group() -> None:
    """View or update ~/.config/colophon/config.toml (env vars override)."""


@config_group.command("list")
@click.option("--json", "as_json", is_flag=True)
def config_list(as_json: bool) -> None:
    """Show all settings in ~/.config/colophon/config.toml."""
    cfg_path = default_config_path()
    data = load_config(cfg_path)
    if as_json:
        click.echo(json.dumps({"path": str(cfg_path), "values": data}, indent=2))
        return
    click.echo(f"config: {cfg_path}")
    if not data:
        click.echo("  (no overrides set; using defaults)")
        return
    for k, v in sorted(data.items()):
        click.echo(f"  {k} = {v}")


@config_group.command("get")
@click.argument("key", type=click.Choice(sorted(KNOWN_KEYS)))
def config_get(key: str) -> None:
    """Get a single config value."""
    data = load_config()
    if key not in data:
        raise SystemExit(1)
    val = data[key]
    click.echo("true" if val is True else ("false" if val is False else str(val)))


@config_group.command("set")
@click.argument("key", type=click.Choice(sorted(KNOWN_KEYS)))
@click.argument("value")
def config_set(key: str, value: str) -> None:
    """Set a config value in ~/.config/colophon/config.toml."""
    try:
        parsed = parse_config_value(key, value)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    data = load_config()
    data[key] = parsed
    path = save_config(data)
    click.echo(f"{path}: {key} = {parsed}")


@config_group.command("unset")
@click.argument("key", type=click.Choice(sorted(KNOWN_KEYS)))
def config_unset(key: str) -> None:
    """Remove a config key from ~/.config/colophon/config.toml."""
    data = load_config()
    if key in data:
        del data[key]
        save_config(data)
        click.echo(f"unset {key}")
    else:
        click.echo(f"{key} was not set")


@main.group("keys")
def keys_group() -> None:
    """Manage local age seal keys and multi-machine encryption recipients."""


@keys_group.command("init")
@click.option("-o", "--output", "output_path", default=None, help="Output seal key path.")
@click.option("--force", is_flag=True, help="Overwrite an existing seal key.")
@click.option("--json", "as_json", is_flag=True)
def keys_init(output_path: str | None, force: bool, as_json: bool) -> None:
    """Generate a native age X25519 seal key at ~/.config/colophon/seal.key."""
    dest = Path(output_path).expanduser() if output_path else None
    try:
        path, pubkey = generate_seal_key(dest, force=force)
    except FileExistsError as exc:
        raise click.ClickException(str(exc)) from exc
    if as_json:
        click.echo(json.dumps({"path": str(path), "public_key": pubkey}, indent=2))
        return
    click.echo(f"wrote {path} (0600)")
    click.echo(f"public key: {pubkey}")


@keys_group.command("add")
@click.argument("key_or_path")
@click.option("--json", "as_json", is_flag=True)
def keys_add(key_or_path: str, as_json: bool) -> None:
    """Add an age1... or SSH public key (or .pub file) as a seal recipient."""
    try:
        added = add_recipient(key_or_path)
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc
    dest = default_recipients_path()
    if as_json:
        click.echo(json.dumps({"added": added, "recipients_file": str(dest)}, indent=2))
        return
    click.echo(f"added to {dest}: {added[:48]}{'…' if len(added) > 48 else ''}")


@keys_group.command("remove")
@click.argument("pattern")
@click.option("--json", "as_json", is_flag=True)
def keys_remove(pattern: str, as_json: bool) -> None:
    """Remove recipients matching a key or prefix from ~/.config/colophon/recipients."""
    count = remove_recipient(pattern)
    if as_json:
        click.echo(json.dumps({"removed": count}, indent=2))
        raise SystemExit(0 if count else 1)
    click.echo(f"removed {count} recipient(s)")
    raise SystemExit(0 if count else 1)


@keys_group.command("list")
@click.option("--json", "as_json", is_flag=True)
def keys_list(as_json: bool) -> None:
    """List local seal key and active encryption recipients."""
    seal_path = default_seal_key_path()
    seal_pub = read_seal_public_key(seal_path)
    key_ref = resolve_signing_key()
    ssh_pub = read_pubkey_line(key_ref) if key_ref else None
    rcpts = resolve_recipients(ssh_pub)
    payload = {
        "seal_key_path": str(seal_path),
        "seal_public_key": seal_pub,
        "recipients_file": str(default_recipients_path()),
        "active_recipients": rcpts,
    }
    if as_json:
        click.echo(json.dumps(payload, indent=2))
        return
    click.echo(f"seal key:   {seal_path} ({seal_pub or 'not created'})")
    click.echo(f"recipients ({len(rcpts)}):")
    for r in rcpts:
        click.echo(f"  {r[:68]}{'…' if len(r) > 68 else ''}")


@main.command()
@click.option(
    "-o",
    "--output",
    "output_path",
    default=None,
    help=f"Output key path (default: {default_seal_key_path()}).",
)
@click.option("--force", is_flag=True, help="Overwrite an existing seal key.")
@click.option("--json", "as_json", is_flag=True)
def keygen(output_path: str | None, force: bool, as_json: bool) -> None:
    """Generate a native age X25519 seal key for multi-machine / 1Password setups."""
    dest = Path(output_path).expanduser() if output_path else None
    try:
        path, pubkey = generate_seal_key(dest, force=force)
    except FileExistsError as exc:
        raise click.ClickException(str(exc)) from exc
    if as_json:
        click.echo(json.dumps({"path": str(path), "public_key": pubkey}, indent=2))
        return
    click.echo(f"wrote {path} (0600)")
    click.echo(f"public key: {pubkey}")
    click.echo("Add this public key to ~/.config/colophon/recipients on any other machine.")


@main.command()
@click.argument(
    "name",
    type=click.Choice(sorted(SCHEMA_MODELS)),
    default="statement",
)
def schema(name: str) -> None:
    """Print the JSON Schema for a Colophon v1 wire model."""
    click.echo(json.dumps(SCHEMA_MODELS[name].model_json_schema(), indent=2))


@main.command()
@click.option("--json", "as_json", is_flag=True)
def doctor(as_json: bool) -> None:
    """Check signing key policy, local cache, and remote /api/v1/info."""
    db_path = default_db_path()
    remote = default_remote_url()
    key_path = resolve_signing_key()
    pubkey: str | None = None
    fp: str | None = None
    key_policy_ok: bool | None = None
    remote_ok: bool | None = None
    server_info: dict[str, Any] | None = None

    if key_path:
        try:
            pubkey = read_pubkey_line(key_path)
            fp = ssh_pubkey_fingerprint(pubkey)
            key_policy_ok, _ = check_key_policy(pubkey)
        except Exception as exc:
            debug(f"doctor key check failed: {exc}")

    if remote:
        try:
            server_info = remote_info(remote)
            remote_ok = True
        except Exception:
            remote_ok = False

    seal_path = default_seal_key_path()
    seal_pub = read_seal_public_key(seal_path)
    needs_seal_key = isinstance(key_path, str) and not seal_pub
    rcpts = resolve_recipients(pubkey)

    info = {
        "db_path": str(db_path),
        "remote": remote,
        "remote_ok": remote_ok,
        "server_info": server_info,
        "signing_key": (
            f"{str(key_path)[:32]}… (agent/1Password)"
            if isinstance(key_path, str)
            else (str(key_path) if key_path else None)
        ),
        "signer": fp,
        "key_policy_ok": key_policy_ok,
        "seal_key_path": str(seal_path),
        "seal_public_key": seal_pub,
        "needs_seal_key": needs_seal_key,
        "recipients_count": len(rcpts),
    }
    if as_json:
        click.echo(json.dumps(info, indent=2))
    else:
        render_doctor(info)
        if needs_seal_key and sys.stdin.isatty() and sys.stdout.isatty():
            click.echo(
                "\nYour SSH signing key is agent/1Password-backed (not on disk), so age cannot "
                "decrypt sealed entries with it."
            )
            if click.confirm(f"Create a local age seal key at {seal_path} now?", default=True):
                created_path, created_pub = generate_seal_key(seal_path)
                seal_pub = created_pub
                needs_seal_key = False
                click.echo(f"\nCreated {created_path} (0600)")
                click.echo("To decrypt entries from other machines, run this on each other host:")
                click.echo(f"  colo keys add {created_pub}")
        elif needs_seal_key:
            click.echo(
                "\nRun `colo keys init` to create a local age seal key, then run "
                "`colo keys add <public-key>` on your other machines."
            )
    ok = bool(
        key_path
        and pubkey
        and key_policy_ok is not False
        and remote_ok is not False
        and not needs_seal_key
    )
    raise SystemExit(0 if ok else 1)


@main.command()
@click.option("--json", "as_json", is_flag=True)
def stats(as_json: bool) -> None:
    """Summarize locally cached Colophon entries and sessions."""
    db_path = default_db_path()
    with LedgerDB(db_path) as db:
        total = db.conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0]
        unsynced = db.conn.execute(
            "SELECT COUNT(*) FROM entries WHERE synced_at IS NULL"
        ).fetchone()[0]
        sessions_count = db.conn.execute(
            "SELECT COUNT(DISTINCT session_id) FROM entries WHERE session_id != ''"
        ).fetchone()[0]
        top_sessions = db.list_sessions(limit=5)

    payload = {
        "db_path": str(db_path),
        "entries": total,
        "synced": total - unsynced,
        "unsynced": unsynced,
        "sessions": sessions_count,
        "recent_sessions": top_sessions,
    }
    if as_json:
        click.echo(json.dumps(payload, indent=2))
        return
    console.print(
        f"[bold]colophon[/bold]  entries={total}  synced={total - unsynced}  "
        f"unsynced={unsynced}  sessions={sessions_count}"
    )
    for s in top_sessions:
        sid = short_session(str(s["session_id"]))
        console.print(
            f"  [cyan]{sid}[/cyan]  entries={s['entry_count']}  [dim]{s['last_seen_at']}[/dim]"
        )


@main.command()
@click.option("--json", "as_json", is_flag=True)
def status(as_json: bool) -> None:
    """Show local cache status and active environment."""
    db_path = default_db_path()
    ctx = detect_context()
    with LedgerDB(db_path) as db:
        e_count = db.conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0]
        unsynced = db.conn.execute(
            "SELECT COUNT(*) FROM entries WHERE synced_at IS NULL"
        ).fetchone()[0]
        s_count = db.conn.execute("SELECT COUNT(DISTINCT session_id) FROM entries").fetchone()[0]

    info = {
        "db_path": str(db_path),
        "remote": default_remote_url(),
        "entries": e_count,
        "sessions": s_count,
        "unsynced": unsynced,
        "active_context": ctx.__dict__ if ctx else None,
        "git_on_path": shutil.which("git"),
        "gh_on_path": shutil.which("gh"),
    }
    if as_json:
        click.echo(json.dumps(info, indent=2))
        return
    click.echo(f"db:       {db_path}")
    click.echo(f"remote:   {info['remote'] or '(local only)'}")
    click.echo(f"cache:    entries={e_count} sessions={s_count} unsynced={unsynced}")
    click.echo(f"context:  {ctx.session_id if ctx else 'none (human shell)'}")
    click.echo(f"git:      {info['git_on_path']}")
    click.echo(f"gh:       {info['gh_on_path']}")


@main.command(
    "_shim",
    hidden=True,
    context_settings={"ignore_unknown_options": True, "allow_extra_args": True},
)
@click.argument("tool", type=click.Choice(["git", "gh"]))
@click.pass_context
def run_shim(ctx: click.Context, tool: str) -> None:
    """Internal entrypoint invoked by static git/gh shims."""
    rc = git_shim_main(ctx.args) if tool == "git" else gh_shim_main(ctx.args)
    raise SystemExit(rc)


@main.command()
@click.option("--bin-dir", default=None, hidden=True)
def install(bin_dir: str | None) -> None:
    """Install static git and gh shims into ~/.local/share/colophon/shims."""
    target = Path(bin_dir).expanduser().resolve() if bin_dir else default_shims_dir()
    target.mkdir(parents=True, exist_ok=True)

    # Remove any legacy baked `colo` shim so it never shadows the profile `colo` binary.
    legacy_colo = target / "colo"
    if legacy_colo.is_file():
        head = legacy_colo.read_text(encoding="utf-8", errors="ignore")[:300]
        if "colophon.cli" in head:
            legacy_colo.unlink()
            click.echo(f"removed legacy {legacy_colo}")

    for name, content in [("git", render_git_shim()), ("gh", render_gh_shim())]:
        dest = target / name
        dest.write_text(content, encoding="utf-8")
        dest.chmod(dest.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        click.echo(f"installed {dest}")


@main.command()
@click.option("--bin-dir", default=None, hidden=True)
def uninstall(bin_dir: str | None) -> None:
    """Remove Colophon shims from ~/.local/share/colophon/shims."""
    target = Path(bin_dir).expanduser().resolve() if bin_dir else default_shims_dir()
    removed = 0
    for name in ("git", "gh", "colo"):
        dest = target / name
        if not dest.is_file():
            continue
        head = dest.read_text(encoding="utf-8", errors="ignore")[:300]
        if "# colophon" in head or "colophon.cli" in head:
            dest.unlink()
            click.echo(f"removed {dest}")
            removed += 1
    if removed == 0:
        click.echo(f"no colophon shims found in {target}")


@main.command("open")
@click.argument("target")
@click.option("--remote", default=None, help="Remote Colophon URL.")
@click.option("--remote-only", is_flag=True, help="Bypass local cache.")
@click.option("--dry-run", is_flag=True, help="Print the resume command without executing it.")
@click.option("--json", "as_json", is_flag=True, help="Emit resolved launch command as JSON.")
def open_session(
    target: str,
    remote: str | None,
    remote_only: bool,
    dry_run: bool,
    as_json: bool,
) -> None:
    """Resume the agent session that created a commit, PR, issue, or entry."""
    remote_url = remote or default_remote_url()
    hashes, artifacts = resolve_target(target)

    entry: dict[str, Any] | None = None
    source = "cache"
    with LedgerDB() as db:
        if not remote_only:
            for h in hashes:
                found = db.lookup_hash(h)
                if found:
                    entry = found[0]
                    break
        if entry is None and remote_url and hashes:
            res_map = remote_lookup(remote_url, hashes)
            for h in hashes:
                found = res_map.get(h, [])
                if found:
                    entry = found[0]
                    source = "remote"
                    env = entry.get("envelope")
                    if isinstance(env, dict):
                        db.put_entry(env, synced=True)
                    break

    if entry is None:
        raise click.ClickException(f"No provenance record found for {target}")

    rec = normalize_entry(
        entry,
        source=source,
        artifacts=artifacts,
        deep_enrich=True,
    )
    session_id = rec.get("session")
    if not session_id:
        raise click.ClickException(
            "Entry is sealed and could not be decrypted with your local key."
        )

    local = rec.get("local")
    local_dict: dict[str, Any] = local if isinstance(local, dict) else {}
    raw_unsealed = local_dict.get("unsealed")
    unsealed: dict[str, Any] = raw_unsealed if isinstance(raw_unsealed, dict) else {}
    raw_ext = rec.get("ext")
    ext: dict[str, Any] = raw_ext if isinstance(raw_ext, dict) else {}
    agent = str(unsealed.get("agent") or ext.get("agent") or "pi")
    session_url = local_dict.get("pi_roam_session_url") or unsealed.get("session_url")
    if agent == "pi-roam" and isinstance(session_url, str) and session_url:
        cmd = pi_roam_open_command(str(session_id), session_url=session_url)
    else:
        cmd = build_open_command(agent, str(session_id))
    if not cmd:
        raise click.ClickException(f"Unsupported agent harness for open: {agent}")

    raw_pi = local_dict.get("pi") or local_dict.get("pi_roam")
    pi_meta: dict[str, Any] = raw_pi if isinstance(raw_pi, dict) else {}
    cwd = pi_meta.get("cwd")
    rex_block = unsealed.get("rex_block")

    payload = {
        "target": target,
        "agent": agent,
        "session": str(session_id),
        "cwd": cwd,
        "rex_block": rex_block,
        "command": cmd,
    }
    if as_json:
        click.echo(json.dumps(payload, indent=2))
        return
    if dry_run:
        if cwd:
            click.echo(f"cd {cwd} && {' '.join(cmd)}")
        else:
            click.echo(" ".join(cmd))
        return

    binary = shutil.which(cmd[0])
    if not binary:
        raise click.ClickException(f"`{cmd[0]}` not found on PATH")
    if cwd and Path(str(cwd)).is_dir():
        os.chdir(str(cwd))
    os.execv(binary, [binary, *cmd[1:]])


for _artifact_module in ARTIFACT_MODULES:
    if _artifact_module.cli_group is not None:
        main.add_command(_artifact_module.cli_group)


if __name__ == "__main__":
    main()
