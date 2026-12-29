"""CLI for querying, attesting, syncing, and managing the agent attribution ledger."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

from .context import AgentContext, detect_context
from .db import LedgerDB, default_db_path
from .enrich import enrich_git_commit, enrich_github_ref, find_pi_session_file, normalize_entry
from .record import record_attestation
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

    return candidate_subject_hashes(target), None, enrich_github_ref(target)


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
                # Enforce same-signer invariant: never graft entries from another key.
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


def _cmd_who(args: argparse.Namespace) -> int:
    target: str = args.target
    remote = args.remote or default_remote_url()
    hashes, git_info, github_info = _resolve_target_hashes(target)

    if args.raw:
        raw_entries: list[dict[str, Any]] = []
        seen_raw: set[str] = set()
        with LedgerDB() as db:
            if not args.remote_only:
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
            if not raw_entries and remote and hashes:
                res_map = remote_lookup(remote, hashes)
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
        print(json.dumps(raw_entries, indent=2))
        return 0 if raw_entries else 1

    records: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    with LedgerDB() as db:
        if not args.remote_only:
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
                                include_envelope=args.include_envelope,
                            )
                        )

        if not records and remote and hashes:
            try:
                res_map = remote_lookup(remote, hashes)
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
                    if isinstance(env, dict):
                        db.put_entry(env, synced=True)
                    records.append(
                        normalize_entry(
                            entry,
                            source="remote",
                            git_info=git_info,
                            github_info=github_info,
                            include_envelope=args.include_envelope,
                        )
                    )

        if records:
            _follow_same_signer_relations(records, db, remote)

    return _emit_who(records, as_json=args.json, target=target)


def _emit_who(records: list[dict[str, Any]], *, as_json: bool, target: str) -> int:
    if as_json:
        print(json.dumps(records, indent=2))
        return 0 if records else 1
    if not records:
        print(f"No agent record for {target}")
        return 1
    for r in records:
        sig = "verified" if r["verified"] else "UNVERIFIED"
        print(f"{target}  [{r['source']}, {sig}]")
        print(f"  session: {r['session']}")
        print(f"  signer:  {r['signer']}")
        print(f"  entry:   {r['id']}")
        print(f"  subject: {r['subject']}")
        print(f"  when:    {r['ts']}")
        local = r.get("local") or {}
        if local.get("pi_session_file"):
            print(f"  pi log:  {local['pi_session_file']}")
        git_meta = local.get("git")
        if git_meta:
            print(f"  git:     {git_meta['repo']} {git_meta['sha'][:10]} {git_meta['subject']}")
        gh_meta = local.get("github")
        if gh_meta:
            auth = gh_meta.get("author") or "?"
            v = gh_meta.get("author_key_verified")
            v_str = " (key verified)" if v is True else (" (KEY MISMATCH)" if v is False else "")
            print(
                f"  github:  {gh_meta['repo']}#{gh_meta['number']} [{gh_meta.get('state')}] "
                f"@{auth}{v_str} — {gh_meta.get('title')}"
            )
        for rel in r.get("related") or []:
            print(
                f"  via {rel['relation']}: entry={rel['id'][:10]} "
                f"session={str(rel.get('session') or '')[:8]}"
            )
    return 0


def _cmd_attest(args: argparse.Namespace) -> int:
    ctx = detect_context()
    if ctx is None:
        if not args.session:
            sys.stderr.write(
                "colo: no active agent session (pass --session or set PI_SESSION_ID)\n"
            )
            return 1
        ctx = AgentContext(
            session_id=args.session,
            agent="manual",
            agent_name=None,
            model=None,
            provider=None,
            session_file=None,
            host=os.uname().nodename,
            cwd=str(Path.cwd()),
        )

    ext: dict[str, str] = {}
    for pair in args.ext or []:
        if "=" in pair:
            k, v = pair.split("=", 1)
            ext[k] = v

    eid = record_attestation(
        ctx,
        subject_uri=args.subject_uri,
        relations=[("supersedes", args.alias_of)] if args.alias_of else None,
        ext=ext or None,
        signing_key=Path(args.signing_key).expanduser() if args.signing_key else None,
        seal=True if args.seal else None,
    )
    s_hash = subject_hash(args.subject_uri)
    out = {
        "id": eid,
        "subject": s_hash,
        "session": ctx.session_id,
    }
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(f"recorded entry={eid[:12]} subject={s_hash[:16]}... session={ctx.session_id[:8]}")
    return 0


def _cmd_sync(args: argparse.Namespace) -> int:
    remote = args.remote or default_remote_url()
    if not remote:
        if not args.quiet:
            sys.stderr.write("colo: remote sync is disabled (pass --remote URL)\n")
        return 1
    with LedgerDB() as db:
        stats = sync_pending(db, remote_url=remote, limit=args.limit)
    if args.json:
        print(json.dumps(stats, indent=2))
    elif not args.quiet:
        print(f"synced={stats['synced']} failed={stats['failed']}")
    return 0 if stats["failed"] == 0 else 1


def _cmd_recent(args: argparse.Namespace) -> int:
    with LedgerDB() as db:
        entries = db.recent(limit=args.limit)
    records = [normalize_entry(e, source="cache") for e in entries]
    if args.json:
        print(json.dumps(records, indent=2))
        return 0
    if not records:
        print("No entries cached locally yet.")
        return 0
    for r in records:
        print(
            f"{r['ts']}  entry={r['id'][:10]}  session={str(r['session'])[:8]}  "
            f"subject={str(r['subject'])[:12]}  signer={str(r['signer'])[:18]}"
        )
    return 0


def _cmd_session(args: argparse.Namespace) -> int:
    remote = args.remote or default_remote_url()
    records: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    with LedgerDB() as db:
        for e in db.by_session(args.session_id):
            seen_ids.add(e["id"])
            records.append(normalize_entry(e, source="cache"))

        if (not records or args.remote) and remote:
            try:
                remote_entries = remote_session(remote, args.session_id)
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

    if args.json:
        print(json.dumps({"session_id": args.session_id, "entries": records}, indent=2))
        return 0 if records else 1
    if not records:
        print(f"Unknown session: {args.session_id}")
        return 1

    sid = str(records[0]["session"])
    print(f"session:  {sid}")
    print(f"signer:   {records[0]['signer']}")
    pi_log = find_pi_session_file(sid)
    if pi_log:
        print(f"pi log:   {pi_log}")
    print(f"entries ({len(records)}):")
    for r in records:
        print(f"  {r['ts']}  entry={r['id'][:10]}  subject={str(r['subject'])[:16]}")
    return 0


def _cmd_sessions(args: argparse.Namespace) -> int:
    with LedgerDB() as db:
        rows = db.list_sessions(limit=args.limit)
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    if not rows:
        print("No sessions cached locally yet.")
        return 0
    for s in rows:
        print(
            f"{s['last_seen_at']}  {s['session_id'][:8]}  "
            f"signer={str(s['signer'])[:18]}  entries={s['entry_count']}"
        )
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    target = args.entry
    p = Path(target)
    source = "file"
    if p.exists():
        entry = json.loads(p.read_text(encoding="utf-8"))
    else:
        entry = None
        if not args.remote_only:
            with LedgerDB() as db:
                row = db.conn.execute(
                    "SELECT id, envelope_json, synced_at FROM entries WHERE id = ? OR id LIKE ? "
                    "LIMIT 1",
                    (target.lower(), target.lower() + "%"),
                ).fetchone()
                if row:
                    entry = {
                        "id": row["id"],
                        "envelope": json.loads(row["envelope_json"]),
                        "synced_at": row["synced_at"],
                    }
                    source = "cache"
        if entry is None:
            remote = args.remote or default_remote_url()
            if not remote:
                sys.stderr.write("colo: entry not in local cache and remote is disabled\n")
                return 1
            entry = remote_get_entry(remote, target.lower())
            source = "remote"
            env = entry.get("envelope")
            if isinstance(env, dict):
                with LedgerDB() as db:
                    db.put_entry(env, synced=True)

    if args.raw:
        env = entry.get("envelope", entry)
        print(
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
        return 0

    rec = normalize_entry(
        entry,
        source=source,
        include_envelope=args.include_envelope,
        deep_enrich=True,
    )
    if args.json:
        print(json.dumps(rec, indent=2))
        return 0

    sig = "verified" if rec["verified"] else "UNVERIFIED"
    print(f"entry {rec['id']}  [{rec['source']}, {sig}]")
    print(f"  when:    {rec['ts']}")
    print(f"  signer:  {rec['signer']}")
    local = rec.get("local") or {}
    if local.get("signer_identity"):
        print(f"  identity:{local['signer_identity']} (from allowed_signers)")
    print(f"  session: {rec['session']}")
    print(f"  subject: {rec['subject']}")
    pi_meta = local.get("pi")
    if pi_meta:
        print("  pi session:")
        print(f"    file:  {pi_meta['file']}")
        if pi_meta.get("cwd"):
            print(f"    cwd:   {pi_meta['cwd']}")
        if pi_meta.get("model"):
            print(f"    model: {pi_meta['model']}")
        if pi_meta.get("started_at"):
            print(f"    start: {pi_meta['started_at']}")
    git_meta = local.get("git")
    if git_meta:
        print("  git commit (matched locally):")
        print(f"    repo:    {git_meta['repo']}")
        print(f"    sha:     {git_meta['sha']}")
        print(f"    author:  {git_meta['author']}")
        print(f"    subject: {git_meta['subject']}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    target = args.entry
    p = Path(target)
    if p.exists():
        entry = json.loads(p.read_text(encoding="utf-8"))
    else:
        remote = args.remote or default_remote_url()
        if not remote:
            sys.stderr.write("colo: pass --remote URL or a local DSSE JSON file path\n")
            return 1
        entry = remote_get_entry(remote, target)

    result = verify_entry_offline(entry, github_user=args.github_user)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        status = "VERIFIED" if result["ok"] else "FAILED"
        print(f"{status}  entry={result['id']}")
        print(f"  id_ok={result['id_ok']}  sig_ok={result['sig_ok']}")
        print(f"  signer:  {result['signer']}")
        print(f"  session: {result['session']}")
        if result["github_user"]:
            print(f"  github:  {result['github_user']} (match={result['github_key_match']})")
    return 0 if result["ok"] else 1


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


def _resolve_blame_agents(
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
                debug(f"remote blame lookup failed: {exc}")

    return cache


def _cmd_blame(args: argparse.Namespace) -> int:
    real_git = find_real_binary("git", exclude_dir=os.environ.get("COLOPHON_SHIM_DIR"))
    if not real_git:
        sys.stderr.write("colo: git not found on PATH\n")
        return 127

    cmd = [real_git, "blame", "--porcelain"]
    if args.L:
        cmd.extend(["-L", args.L])
    if args.revision:
        cmd.append(args.revision)
    cmd.extend(["--", args.file])

    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        sys.stderr.write(res.stderr)
        return res.returncode

    lines = _parse_blame_porcelain(res.stdout)
    remote = args.remote or default_remote_url()
    cache = _resolve_blame_agents(real_git, {s for s, _, _, _ in lines}, remote)

    if args.json:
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
        print(json.dumps(payload, indent=2))
        return 0

    for sha, lineno, author, text in lines:
        rec = cache[sha]
        if rec:
            who = f"agent:{str(rec.get('session') or '')[:10]}"
        elif sha == _EMPTY_SHA:
            who = "uncommitted"
        else:
            who = f"human:{author[:14]}"
        print(f"{sha[:8]} ({who:<18} {lineno:>4}) {text}")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    db_path = Path(args.db).expanduser()
    httpd, store = make_server(args.host, args.port, db_path)
    print(
        f"colo server listening on http://{args.host}:{args.port} (db={db_path})",
        flush=True,
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        store.close()
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    db_path = default_db_path()
    remote = default_remote_url()
    key_path = resolve_signing_key()
    pubkey: str | None = None
    fp: str | None = None
    remote_ok: bool | None = None

    if key_path:
        try:
            pubkey = read_pubkey_line(key_path)
            fp = ssh_pubkey_fingerprint(pubkey)
        except Exception as exc:
            debug(f"doctor key check failed: {exc}")

    if remote:
        try:
            remote_session(remote, "__doctor_probe__", limit=1)
            remote_ok = True
        except Exception:
            remote_ok = False

    info = {
        "db_path": str(db_path),
        "remote": remote,
        "remote_ok": remote_ok,
        "signing_key": str(key_path) if key_path else None,
        "signer": fp,
    }
    if args.json:
        print(json.dumps(info, indent=2))
    else:
        print(f"db:          {db_path}")
        print(f"remote:      {remote or '(disabled)'} (ok={remote_ok})")
        print(f"signing_key: {key_path or 'MISSING'}")
        print(f"signer:      {fp or '-'}")
    ok = bool(key_path and pubkey and (remote_ok is not False))
    return 0 if ok else 1


def _cmd_status(args: argparse.Namespace) -> int:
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
    if args.json:
        print(json.dumps(info, indent=2))
        return 0
    print(f"db:       {db_path}")
    print(f"remote:   {info['remote'] or '(local only)'}")
    print(f"cache:    entries={e_count} sessions={s_count} unsynced={unsynced}")
    print(f"context:  {ctx.session_id if ctx else 'none (human shell)'}")
    print(f"git:      {info['git_on_path']}")
    print(f"gh:       {info['gh_on_path']}")
    return 0


def _cmd_install(args: argparse.Namespace) -> int:
    repo_root = Path(__file__).resolve().parents[2]
    src_dir = repo_root / "src"
    bin_dir = Path(args.bin_dir).expanduser().resolve()
    bin_dir.mkdir(parents=True, exist_ok=True)

    python_bin = sys.executable

    git_shim = _render_git_shim(bin_dir=bin_dir, src_dir=src_dir, python_bin=python_bin)
    gh_shim = _render_gh_shim(bin_dir=bin_dir, src_dir=src_dir, python_bin=python_bin)
    cli_shim = _render_cli_shim(src_dir=src_dir, python_bin=python_bin)

    for name, content in [("git", git_shim), ("gh", gh_shim), ("colo", cli_shim)]:
        dest = bin_dir / name
        dest.write_text(content, encoding="utf-8")
        dest.chmod(dest.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        print(f"installed {dest}")

    return 0


def _render_git_shim(*, bin_dir: Path, src_dir: Path, python_bin: str) -> str:
    return f"""#!/bin/sh
# colo git shim (fast-path in sh, delegates mutating commands to Python)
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
  && [ -z "${{AGENT_SESSION_ID:-}}" ] && [ -z "${{CLAUDE_SESSION_ID:-}}" ] ); then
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
    export PYTHONPATH="{src_dir}${{PYTHONPATH:+:$PYTHONPATH}}"
    exec "{python_bin}" -m colophon.git_shim "$@"
    ;;
  *)
    exec "$REAL_GIT" "$@"
    ;;
esac
"""


def _render_gh_shim(*, bin_dir: Path, src_dir: Path, python_bin: str) -> str:
    return f"""#!/bin/sh
# colo gh shim (fast-path in sh, delegates issue/pr writes to Python)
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
  && [ -z "${{AGENT_SESSION_ID:-}}" ] && [ -z "${{CLAUDE_SESSION_ID:-}}" ] ); then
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
    export PYTHONPATH="{src_dir}${{PYTHONPATH:+:$PYTHONPATH}}"
    exec "{python_bin}" -m colophon.gh_shim "$@"
    ;;
  *)
    exec "$REAL_GH" "$@"
    ;;
esac
"""


def _render_cli_shim(*, src_dir: Path, python_bin: str) -> str:
    return f"""#!/bin/sh
export PYTHONPATH="{src_dir}${{PYTHONPATH:+:$PYTHONPATH}}"
exec "{python_bin}" -m colophon.cli "$@"
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="colo", description="Tool-agnostic agent attribution ledger")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_who = sub.add_parser("who", help="Look up which agent session created an artifact")
    p_who.add_argument(
        "target", help="Commit SHA/rev, GitHub URL, owner/repo#num, opaque URI, or 64-hex hash"
    )
    p_who.add_argument("--remote", help="Remote public ledger URL (default: $COLOPHON_REMOTE)")
    p_who.add_argument(
        "--remote-only", action="store_true", help="Bypass local cache and query the remote ledger"
    )
    p_who.add_argument(
        "--include-envelope", action="store_true", help="Include raw DSSE envelope in --json output"
    )
    p_who.add_argument(
        "--raw",
        action="store_true",
        help="Print raw DSSE envelope + decoded statement (no enrichment)",
    )
    p_who.add_argument("--json", action="store_true")
    p_who.set_defaults(func=_cmd_who)

    p_att = sub.add_parser(
        "attest",
        help="Sign and record an opaque attestation (e.g. linear:comment:id)",
    )
    p_att.add_argument("subject_uri", help="Canonical opaque URI, e.g. linear:issue:ENG-42")
    p_att.add_argument("--alias-of", help="Previous canonical subject URI superseded by this one")
    p_att.add_argument("--ext", action="append", help="Extra key=value public metadata")
    p_att.add_argument("--signing-key", help="Path to SSH signing key")
    p_att.add_argument("--seal", action="store_true", help="Encrypt session metadata with age")
    p_att.add_argument("--session", help="Session ID (when not inside an agent shell)")
    p_att.add_argument("--json", action="store_true")
    p_att.set_defaults(func=_cmd_attest)

    p_sync = sub.add_parser("sync", help="Flush unsynced DSSE entries from the local outbox")
    p_sync.add_argument("--remote", help="Remote ledger URL (default: $COLOPHON_REMOTE)")
    p_sync.add_argument("--limit", type=int, default=100)
    p_sync.add_argument("--quiet", action="store_true")
    p_sync.add_argument("--json", action="store_true")
    p_sync.set_defaults(func=_cmd_sync)

    p_recent = sub.add_parser("recent", help="List recent locally cached entries")
    p_recent.add_argument("--limit", type=int, default=20)
    p_recent.add_argument("--json", action="store_true")
    p_recent.set_defaults(func=_cmd_recent)

    p_sess = sub.add_parser("session", help="Show everything a session created")
    p_sess.add_argument("session_id", help="Full or prefix session ID")
    p_sess.add_argument("--remote", help="Remote public ledger URL (default: $COLOPHON_REMOTE)")
    p_sess.add_argument("--json", action="store_true")
    p_sess.set_defaults(func=_cmd_session)

    p_sessions = sub.add_parser("sessions", help="List locally cached agent sessions")
    p_sessions.add_argument("--limit", type=int, default=20)
    p_sessions.add_argument("--json", action="store_true")
    p_sessions.set_defaults(func=_cmd_sessions)

    p_ins = sub.add_parser(
        "inspect",
        help="Fetch an opaque entry by ID and enrich it locally (signer, pi session, git commit)",
    )
    p_ins.add_argument("entry", help="Entry ID (64-hex or prefix) or local DSSE JSON file")
    p_ins.add_argument("--remote", help="Remote public ledger URL (default: $COLOPHON_REMOTE)")
    p_ins.add_argument(
        "--remote-only", action="store_true", help="Bypass local cache and fetch from remote"
    )
    p_ins.add_argument(
        "--include-envelope", action="store_true", help="Include raw DSSE envelope in --json output"
    )
    p_ins.add_argument(
        "--raw",
        action="store_true",
        help="Print raw DSSE envelope + decoded statement (no enrichment)",
    )
    p_ins.add_argument("--json", action="store_true")
    p_ins.set_defaults(func=_cmd_inspect)

    p_ver = sub.add_parser(
        "verify", help="Independently verify a DSSE entry's signature and optional GitHub key"
    )
    p_ver.add_argument("entry", help="Entry ID (64-hex) or path to a local DSSE JSON file")
    p_ver.add_argument("--remote", help="Remote public ledger URL (default: $COLOPHON_REMOTE)")
    p_ver.add_argument("--github-user", help="Verify signing key belongs to this GitHub username")
    p_ver.add_argument("--json", action="store_true")
    p_ver.set_defaults(func=_cmd_verify)

    p_blame = sub.add_parser("blame", help="git blame annotated with agent session attribution")
    p_blame.add_argument("file")
    p_blame.add_argument("-L", help="Line range (same as git blame -L)")
    p_blame.add_argument("--revision", help="Blame at a specific revision")
    p_blame.add_argument("--remote", help="Remote public ledger URL for unknown commits")
    p_blame.add_argument("--json", action="store_true")
    p_blame.set_defaults(func=_cmd_blame)

    p_serve = sub.add_parser("serve", help="Run a local reference public ledger HTTP server")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8787)
    p_serve.add_argument("--db", default="~/.local/state/colophon/public-server.db")
    p_serve.set_defaults(func=_cmd_serve)

    p_doc = sub.add_parser("doctor", help="Check signing key, principal, local DB, and remote")
    p_doc.add_argument("--json", action="store_true")
    p_doc.set_defaults(func=_cmd_doctor)

    p_status = sub.add_parser("status", help="Show local cache status and active environment")
    p_status.add_argument("--json", action="store_true")
    p_status.set_defaults(func=_cmd_status)

    p_install = sub.add_parser("install", help="Install git, gh, and colo shims into a bin dir")
    p_install.add_argument(
        "--bin-dir", default="~/.pi/agent/bin", help="Target directory (default: ~/.pi/agent/bin)"
    )
    p_install.set_defaults(func=_cmd_install)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
