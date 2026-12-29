"""Click CLI for Colophon (protocol commands + tool-specific subgroups like `colo git`)."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import click

from .context import AgentContext, detect_context
from .db import LedgerDB, default_db_path
from .enrich import enrich_git_commit, enrich_github_ref, find_pi_session_file, normalize_entry
from .record import record_attestation
from .render import (
    console,
    render_doctor,
    render_git_blame,
    render_git_log,
    render_inspect,
    render_who,
    short_session,
)
from .server import make_server
from .signing import read_pubkey_line, resolve_signing_key, ssh_pubkey_fingerprint
from .spec import (
    candidate_subject_hashes,
    decode_statement,
    git_commit_uri,
    git_patch_uri,
    subject_hash,
)
from .sync import (
    default_remote_url,
    remote_get_entry,
    remote_info,
    remote_lookup,
    remote_session,
    sync_pending,
    verify_entry_offline,
)
from .util import debug, find_real_binary, git_output, git_patch_id

_BLAME_LINE_RE = re.compile(r"^[0-9a-f]{40} ")
_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_EMPTY_SHA = "0" * 40


def _resolve_target_hashes(
    target: str,
) -> tuple[list[str], dict[str, str] | None, dict[str, Any] | None]:
    """Return (candidate 64-hex hashes, optional local git info, optional local gh info)."""
    real_git = find_real_binary("git", exclude_dir=os.environ.get("COLOPHON_SHIM_DIR"))
    if real_git and ":" not in target and "#" not in target and not target.startswith("http"):
        resolved = git_output(real_git, ["rev-parse", "--verify", f"{target}^{{commit}}"])
        if resolved:
            hashes = [subject_hash(git_commit_uri(resolved))]
            pid = git_patch_id(real_git, resolved)
            if pid:
                hashes.append(subject_hash(git_patch_uri(pid)))
            return hashes, enrich_git_commit(real_git, resolved), None

    if _SHA40_RE.match(target):
        return [subject_hash(git_commit_uri(target))], enrich_git_commit(real_git, target), None

    hashes = candidate_subject_hashes(target)
    gh_info = enrich_github_ref(target)
    if gh_info and gh_info.get("node_id"):
        node_hash = subject_hash(f"github:node:{gh_info['node_id']}")
        if node_hash not in hashes:
            hashes.insert(0, node_hash)
    return hashes, None, gh_info


def _follow_same_signer_relations(
    records: list[dict[str, Any]],
    db: LedgerDB,
    remote: str | None,
    *,
    max_depth: int = 4,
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
                norm = normalize_entry(e, source="relation")
                if norm["signer"] != signer or norm["id"] in seen_ids:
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


def _parse_blame_porcelain(stdout: str) -> list[tuple[str, int, str, str]]:
    lines: list[tuple[str, int, str, str]] = []
    commit_authors: dict[str, str] = {}
    cur_sha = ""
    cur_lineno = 0

    for raw in stdout.splitlines():
        if raw.startswith("\t"):
            lines.append((cur_sha, cur_lineno, commit_authors.get(cur_sha, "?"), raw[1:]))
        elif _BLAME_LINE_RE.match(raw):
            parts = raw.split()
            cur_sha = parts[0]
            cur_lineno = int(parts[2])
        elif raw.startswith("author "):
            commit_authors[cur_sha] = raw.removeprefix("author ")
    return lines


def _resolve_commit_map(
    real_git: str, shas: set[str], remote: str | None
) -> dict[str, dict[str, Any] | None]:
    cache: dict[str, dict[str, Any] | None] = {}
    missing: dict[str, list[str]] = {}

    with LedgerDB() as db:
        for sha in shas:
            if sha == _EMPTY_SHA:
                cache[sha] = None
                continue
            hashes = [subject_hash(git_commit_uri(sha))]
            pid = git_patch_id(real_git, sha)
            if pid:
                hashes.append(subject_hash(git_patch_uri(pid)))

            found: dict[str, Any] | None = None
            for h in hashes:
                entries = db.lookup_hash(h)
                if entries:
                    found = normalize_entry(entries[0], source="cache")
                    break
            cache[sha] = found
            if found is None:
                missing[sha] = hashes

        if remote and missing:
            all_hashes = list({h for hs in missing.values() for h in hs})
            try:
                res_map = remote_lookup(remote, all_hashes)
                for sha, hs in missing.items():
                    for h in hs:
                        entries = res_map.get(h, [])
                        if entries:
                            env = entries[0].get("envelope")
                            if isinstance(env, dict):
                                db.put_entry(env, synced=True)
                            cache[sha] = normalize_entry(entries[0], source="remote")
                            break
            except Exception as exc:
                debug(f"remote commit batch lookup failed: {exc}")

    return cache


def _pythonpath_line(src_dir: Path | None) -> str:
    if src_dir is not None and src_dir.is_dir():
        return f'    export PYTHONPATH="{src_dir}${{PYTHONPATH:+:$PYTHONPATH}}"\n'
    return ""


def _render_git_shim(*, bin_dir: Path, src_dir: Path | None, python_bin: str) -> str:
    pp = _pythonpath_line(src_dir)
    return f"""#!/bin/sh
# colophon git shim (write-only capture; read commands exec real git directly)
set -e
SHIM_DIR="{bin_dir}"

_new_path=""
_old_ifs="$IFS"
IFS=":"
for _d in $PATH; do
  if [ "$_d" != "$SHIM_DIR" ]; then
    _new_path="${{_new_path:+${{_new_path}}:}}$_d"
  fi
done
IFS="$_old_ifs"

REAL_GIT=$(PATH="$_new_path" command -v git 2>/dev/null || true)
if [ -z "$REAL_GIT" ]; then
  echo "colo: real git not found on PATH" >&2
  exit 127
fi
export PATH="$_new_path"

if [ "${{_COLOPHON_ACTIVE:-}}" = "1" ] || ( [ -z "${{PI_SESSION_ID:-}}" ] \
  && [ -z "${{COLOPHON_SESSION_ID:-}}" ] && [ -z "${{AGENT_SESSION_ID:-}}" ] \
  && [ -z "${{CLAUDE_SESSION_ID:-}}" ] ); then
  exec "$REAL_GIT" "$@"
fi

_sub=""
_skip_next=0
for _arg in "$@"; do
  if [ "$_skip_next" = "1" ]; then
    _skip_next=0
    continue
  fi
  case "$_arg" in
    -C|-c|--git-dir|--work-tree|--namespace|--super-prefix|--config-env|--exec-path)
      _skip_next=1
      ;;
    --)
      break
      ;;
    -*)
      ;;
    *)
      _sub="$_arg"
      break
      ;;
  esac
done

case "$_sub" in
  commit|cherry-pick|merge|rebase|revert|am)
    export _COLOPHON_ACTIVE=1
    export COLOPHON_SHIM_DIR="$SHIM_DIR"
    export COLOPHON_REAL_GIT="$REAL_GIT"
{pp}    exec "{python_bin}" -m colophon.git_shim "$@"
    ;;
  *)
    exec "$REAL_GIT" "$@"
    ;;
esac
"""


def _render_gh_shim(*, bin_dir: Path, src_dir: Path | None, python_bin: str) -> str:
    pp = _pythonpath_line(src_dir)
    return f"""#!/bin/sh
# colophon gh shim (write-only capture; read commands exec real gh directly)
set -e
SHIM_DIR="{bin_dir}"

_new_path=""
_old_ifs="$IFS"
IFS=":"
for _d in $PATH; do
  if [ "$_d" != "$SHIM_DIR" ]; then
    _new_path="${{_new_path:+${{_new_path}}:}}$_d"
  fi
done
IFS="$_old_ifs"

REAL_GH=$(PATH="$_new_path" command -v gh 2>/dev/null || true)
if [ -z "$REAL_GH" ]; then
  echo "colo: real gh not found on PATH" >&2
  exit 127
fi
export PATH="$_new_path"

if [ "${{_COLOPHON_ACTIVE:-}}" = "1" ] || ( [ -z "${{PI_SESSION_ID:-}}" ] \
  && [ -z "${{COLOPHON_SESSION_ID:-}}" ] && [ -z "${{AGENT_SESSION_ID:-}}" ] \
  && [ -z "${{CLAUDE_SESSION_ID:-}}" ] ); then
  exec "$REAL_GH" "$@"
fi

_w1=""
_w2=""
_skip_next=0
for _arg in "$@"; do
  if [ "$_skip_next" = "1" ]; then
    _skip_next=0
    continue
  fi
  case "$_arg" in
    -R|--repo)
      _skip_next=1
      ;;
    -*)
      ;;
    *)
      if [ -z "$_w1" ]; then
        _w1="$_arg"
      elif [ -z "$_w2" ]; then
        _w2="$_arg"
        break
      fi
      ;;
  esac
done

case "${{_w1}}:${{_w2}}" in
  issue:create|issue:comment|pr:create|pr:comment|pr:review|pr:merge)
    export _COLOPHON_ACTIVE=1
    export COLOPHON_SHIM_DIR="$SHIM_DIR"
    export COLOPHON_REAL_GH="$REAL_GH"
{pp}    exec "{python_bin}" -m colophon.gh_shim "$@"
    ;;
  *)
    exec "$REAL_GH" "$@"
    ;;
esac
"""


def _render_cli_shim(*, src_dir: Path | None, python_bin: str) -> str:
    pp = (
        f'export PYTHONPATH="{src_dir}${{PYTHONPATH:+:$PYTHONPATH}}"\n'
        if (src_dir and src_dir.is_dir())
        else ""
    )
    return f"""#!/bin/sh
{pp}exec "{python_bin}" -m colophon.cli "$@"
"""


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
    hashes, git_info, github_info = _resolve_target_hashes(target)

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
                                git_info=git_info,
                                github_info=github_info,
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
                            git_info=git_info,
                            github_info=github_info,
                            include_envelope=include_envelope,
                            public_only=public_only,
                        )
                    )

        if records:
            _follow_same_signer_relations(records, db, remote_url)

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
            f"{s['last_seen_at']}  {s['session_id'][:8]}  "
            f"signer={str(s['signer'])[:18]}  entries={s['entry_count']}"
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
        click.echo(
            f"{r['ts']}  entry={r['id'][:10]}  session={str(r['session'])[:8]}  "
            f"subject={str(r['subject'])[:12]}  signer={str(r['signer'])[:18]}"
        )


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

    result = verify_entry_offline(entry, github_user=github_user)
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
            ktype = pubkey.split()[0]
            key_policy_ok = ktype in (
                "ssh-ed25519",
                "ecdsa-sha2-nistp384",
                "ecdsa-sha2-nistp521",
                "ssh-rsa",
            )
        except Exception as exc:
            debug(f"doctor key check failed: {exc}")

    if remote:
        try:
            server_info = remote_info(remote)
            remote_ok = True
        except Exception:
            remote_ok = False

    info = {
        "db_path": str(db_path),
        "remote": remote,
        "remote_ok": remote_ok,
        "server_info": server_info,
        "signing_key": str(key_path) if key_path else None,
        "signer": fp,
        "key_policy_ok": key_policy_ok,
    }
    if as_json:
        click.echo(json.dumps(info, indent=2))
    else:
        render_doctor(info)
    ok = bool(key_path and pubkey and key_policy_ok is not False and remote_ok is not False)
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


@main.command()
@click.option("--bin-dir", default="~/.pi/agent/bin", show_default=True)
def install(bin_dir: str) -> None:
    """Install git, gh, and colo shims into a target bin directory."""
    repo_root = Path(__file__).resolve().parents[2]
    src_dir = repo_root / "src"
    target = Path(bin_dir).expanduser().resolve()
    target.mkdir(parents=True, exist_ok=True)
    python_bin = sys.executable

    shims = [
        ("git", _render_git_shim(bin_dir=target, src_dir=src_dir, python_bin=python_bin)),
        ("gh", _render_gh_shim(bin_dir=target, src_dir=src_dir, python_bin=python_bin)),
        ("colo", _render_cli_shim(src_dir=src_dir, python_bin=python_bin)),
    ]
    for name, content in shims:
        dest = target / name
        dest.write_text(content, encoding="utf-8")
        dest.chmod(dest.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        click.echo(f"installed {dest}")


@main.command()
@click.option("--bin-dir", default="~/.pi/agent/bin", show_default=True)
def uninstall(bin_dir: str) -> None:
    """Safely remove Colophon shims from a bin directory (never removes non-Colophon binaries)."""
    target = Path(bin_dir).expanduser().resolve()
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


def _build_resume_command(agent: str | None, session_id: str) -> list[str] | None:
    if agent in (None, "pi"):
        return ["pi", "--session", session_id]
    if agent == "claude":
        return ["claude", "--resume", session_id]
    if agent == "codex":
        return ["codex", "resume", session_id]
    return None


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
    hashes, git_info, github_info = _resolve_target_hashes(target)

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
        git_info=git_info,
        github_info=github_info,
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
    cmd = _build_resume_command(agent, str(session_id))
    if not cmd:
        raise click.ClickException(f"Unsupported agent harness for open: {agent}")

    raw_pi = local_dict.get("pi")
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


@main.group("git")
def git_group() -> None:
    """Git views enriched with Colophon provenance."""


@git_group.command("blame")
@click.argument("file")
@click.option("-L", "line_range", default=None, help="Line range (same as git blame -L).")
@click.option("--revision", default=None, help="Blame at a specific revision.")
@click.option("--remote", default=None, help="Remote Colophon URL.")
@click.option("--json", "as_json", is_flag=True)
def git_blame(
    file: str,
    line_range: str | None,
    revision: str | None,
    remote: str | None,
    as_json: bool,
) -> None:
    """Run git blame annotated with agent session provenance."""
    real_git = find_real_binary("git", exclude_dir=os.environ.get("COLOPHON_SHIM_DIR"))
    if not real_git:
        raise click.ClickException("git not found on PATH")

    cmd = [real_git, "blame", "--porcelain"]
    if line_range:
        cmd.extend(["-L", line_range])
    if revision:
        cmd.append(revision)
    cmd.extend(["--", file])

    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        sys.stderr.write(res.stderr)
        raise SystemExit(res.returncode)

    lines = _parse_blame_porcelain(res.stdout)
    remote_url = remote or default_remote_url()
    cache = _resolve_commit_map(real_git, {s for s, _, _, _ in lines}, remote_url)

    if as_json:
        payload = [
            {
                "line": lineno,
                "sha": sha,
                "git_author": author,
                "agent": cache[sha],
                "text": text,
            }
            for sha, lineno, author, text in lines
        ]
        click.echo(json.dumps(payload, indent=2))
        return

    render_git_blame(lines, cache, _EMPTY_SHA)


@git_group.command("log")
@click.argument("git_args", nargs=-1)
@click.option("-n", "--limit", default=20, type=int, show_default=True)
@click.option("--remote", default=None, help="Remote Colophon URL.")
@click.option("--json", "as_json", is_flag=True)
def git_log(git_args: tuple[str, ...], limit: int, remote: str | None, as_json: bool) -> None:
    """Run git log annotated with agent session provenance (accepts rev ranges and paths)."""
    real_git = find_real_binary("git", exclude_dir=os.environ.get("COLOPHON_SHIM_DIR"))
    if not real_git:
        raise click.ClickException("git not found on PATH")

    res = subprocess.run(
        [real_git, "log", f"-n{limit}", "--format=%H\t%an\t%ad\t%s", "--date=short", *git_args],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        sys.stderr.write(res.stderr)
        raise SystemExit(res.returncode)

    commits: list[tuple[str, str, str, str]] = []
    for raw in res.stdout.splitlines():
        parts = raw.split("\t", 3)
        if len(parts) == 4:
            commits.append((parts[0], parts[1], parts[2], parts[3]))

    remote_url = remote or default_remote_url()
    cache = _resolve_commit_map(real_git, {c[0] for c in commits}, remote_url)

    if as_json:
        payload = [
            {
                "sha": sha,
                "author": author,
                "date": date,
                "subject": subj,
                "agent": cache[sha],
            }
            for sha, author, date, subj in commits
        ]
        click.echo(json.dumps(payload, indent=2))
        return

    render_git_log(commits, cache)


@git_group.command("show")
@click.argument("rev", default="HEAD")
@click.option("--remote", default=None, help="Remote Colophon URL.")
@click.option("--json", "as_json", is_flag=True)
def git_show(rev: str, remote: str | None, as_json: bool) -> None:
    """Show a commit's metadata, diffstat, and verified Colophon provenance."""
    real_git = find_real_binary("git", exclude_dir=os.environ.get("COLOPHON_SHIM_DIR"))
    if not real_git:
        raise click.ClickException("git not found on PATH")

    sha = git_output(real_git, ["rev-parse", "--verify", f"{rev}^{{commit}}"])
    if not sha:
        raise click.ClickException(f"Unknown git revision: {rev}")

    git_meta = enrich_git_commit(real_git, sha)
    stat_out = git_output(real_git, ["show", "--stat", "--format=", sha]) or ""
    remote_url = remote or default_remote_url()
    rec = _resolve_commit_map(real_git, {sha}, remote_url).get(sha)

    if as_json:
        click.echo(json.dumps({"git": git_meta, "stat": stat_out, "provenance": rec}, indent=2))
        return

    if rec:
        render_who(sha[:10], [rec])
    elif git_meta:
        console.print(
            f"[yellow]{sha[:10]}[/yellow]  {git_meta['subject']}  [dim](unattested)[/dim]"
        )
    if stat_out:
        console.print(stat_out, style="dim")


if __name__ == "__main__":
    main()
