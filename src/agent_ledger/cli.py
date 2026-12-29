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
from .server import make_server
from .signing import read_pubkey_line, resolve_signing_key, ssh_pubkey_fingerprint, verify_dsse
from .spec import (
    candidate_subject_hashes,
    decode_statement,
    git_commit_uri,
    git_patch_uri,
    subject_hash,
)
from .sync import (
    _fetch_github_pubkeys,
    default_remote_url,
    remote_get_entry,
    remote_lookup,
    remote_session,
    resolve_or_detect_principal,
    spawn_background_sync,
    sync_pending,
    verify_entry_offline,
)
from .util import debug, find_real_binary, git_output, git_patch_id, parse_github_url

_REPO_REF_RE = re.compile(r"^(?P<repo>[^/\s]+/[^#\s]+)#(?P<num>\d+)$")
_BLAME_LINE_RE = re.compile(r"^[0-9a-f]{40} ")
_EMPTY_SHA = "0" * 40


def _format_actor(row: dict[str, Any]) -> str:
    label = row.get("agent_name") or row.get("agent") or "agent"
    model = row.get("model")
    sid = (row.get("session_id") or "")[:8]
    principal = row.get("principal")
    prefix = f"{principal} / " if principal else ""
    if model:
        return f"{prefix}{label} ({model}) [{sid}]"
    return f"{prefix}{label} [{sid}]"


def _remote_entry_to_row(entry: dict[str, Any], *, target: str) -> dict[str, Any]:
    env = entry.get("envelope", entry)
    stmt = decode_statement(env)
    pred = stmt.get("predicate", {})
    actor = pred.get("actor", {})
    subjects = stmt.get("subject") or []
    primary_hash = (subjects[0].get("digest") or {}).get("sha256") if subjects else None
    verified = verify_dsse(env)
    return {
        "kind": pred.get("kind", "unknown"),
        "repo": "(public-ledger)",
        "external_id": target,
        "subject_hash": primary_hash,
        "entry_id": entry.get("id"),
        "principal": actor.get("principal"),
        "agent": actor.get("agent"),
        "agent_name": actor.get("name"),
        "model": actor.get("model"),
        "session_id": actor.get("session"),
        "created_at": pred.get("ts"),
        "verified": verified,
        "resolved_via": "remote" + (" (dsse sig verified)" if verified else " (UNVERIFIED)"),
    }


def _lookup_local(db: LedgerDB, target: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Return local matches for target plus blind hashes to try remotely."""
    gh = parse_github_url(target)
    if gh:
        rows = db.lookup_github(url=gh["url"]) or db.lookup_github(
            repo=gh["repo"], ref=gh["external_id"]
        )
        return rows, candidate_subject_hashes(target)

    if m := _REPO_REF_RE.match(target):
        rows = db.lookup_github(repo=m.group("repo"), ref=f"#{m.group('num')}")
        return rows, candidate_subject_hashes(target)

    if ":" in target and not target.startswith("http"):
        h = subject_hash(target)
        return db.lookup_by_hash(h), [h]

    sha = target
    patch_id: str | None = None
    real_git = find_real_binary("git", exclude_dir=os.environ.get("AGENT_LEDGER_SHIM_DIR"))
    if real_git:
        resolved = git_output(real_git, ["rev-parse", "--verify", f"{target}^{{commit}}"])
        if resolved:
            sha = resolved
            patch_id = git_patch_id(real_git, sha)

    row = db.lookup_commit(sha, patch_id=patch_id)
    if row:
        return [row], []

    if re.match(r"^[0-9a-fA-F]{40}$", sha):
        hashes = [subject_hash(git_commit_uri(sha))]
        if patch_id:
            hashes.append(subject_hash(git_patch_uri(patch_id)))
        return [], hashes
    return [], candidate_subject_hashes(target)


def _remote_who_rows(
    remote: str, candidate_hashes: list[str], *, target: str
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    try:
        res_map = remote_lookup(remote, candidate_hashes)
        for h in candidate_hashes:
            for entry in res_map.get(h, []):
                eid = str(entry.get("id", ""))
                if eid and eid in seen_ids:
                    continue
                seen_ids.add(eid)
                rows.append(_remote_entry_to_row(entry, target=target))
    except Exception as exc:
        debug(f"remote lookup failed: {exc}")
        return []
    return rows


def _cmd_who(args: argparse.Namespace) -> int:
    target: str = args.target
    with LedgerDB() as db:
        rows, candidate_hashes = _lookup_local(db, target)

    if rows:
        return _emit_who(rows, as_json=args.json, target=target)

    remote = args.remote or default_remote_url()
    if remote and candidate_hashes:
        remote_rows = _remote_who_rows(remote, candidate_hashes, target=target)
        if remote_rows:
            return _emit_who(remote_rows, as_json=args.json, target=target)

    return _emit_who([], as_json=args.json, target=target)


def _emit_who(rows: list[dict[str, Any]], *, as_json: bool, target: str) -> int:
    if as_json:
        print(json.dumps(rows, indent=2))
        return 0 if rows else 1
    if not rows:
        print(f"No agent record for {target}")
        return 1
    for r in rows:
        via = (
            f" (via {r['resolved_via']})"
            if r.get("resolved_via") and r["resolved_via"] != "direct"
            else ""
        )
        print(f"{r['kind']}  {r['repo']}  {r['external_id']}{via}")
        print(f"  actor:   {_format_actor(r)}")
        print(f"  session: {r['session_id']}")
        if r.get("session_file"):
            print(f"  log:     {r['session_file']}")
        if r.get("title"):
            print(f"  title:   {r['title']}")
        if r.get("url"):
            print(f"  url:     {r['url']}")
        if r.get("subject_hash"):
            print(f"  hash:    {r['subject_hash']}")
        print(f"  when:    {r['created_at']}")
    return 0


def _cmd_attest(args: argparse.Namespace) -> int:
    ctx = detect_context()
    if ctx is None:
        if not args.session:
            sys.stderr.write(
                "agent-ledger: no active agent session (pass --session or set PI_SESSION_ID)\n"
            )
            return 1
        ctx = AgentContext(
            session_id=args.session,
            agent=args.agent or "manual",
            agent_name=args.name,
            model=args.model,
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

    subject_uri = args.subject_uri
    s_hash = subject_hash(subject_uri)
    with LedgerDB() as db:
        db.record_artifact(
            ctx,
            kind=args.kind,
            repo=args.namespace or subject_uri.split(":", 1)[0],
            external_id=subject_uri,
            subject_uri=subject_uri,
            title=args.title,
            url=args.url,
            alias_of_uri=args.alias_of,
            metadata=ext or None,
        )
    spawn_background_sync()

    out = {
        "subject_uri": subject_uri,
        "subject_hash": s_hash,
        "kind": args.kind,
        "session_id": ctx.session_id,
    }
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(f"recorded {args.kind} {subject_uri} (hash={s_hash[:16]}...)")
    return 0


def _cmd_sync(args: argparse.Namespace) -> int:
    remote = args.remote or default_remote_url()
    if not remote:
        sys.stderr.write("agent-ledger: pass --remote URL or set AGENT_LEDGER_REMOTE\n")
        return 1
    with LedgerDB() as db:
        stats = sync_pending(
            db,
            remote_url=remote,
            signing_key=Path(args.signing_key).expanduser() if args.signing_key else None,
            principal=args.principal,
            limit=args.limit,
        )
    if args.json:
        print(json.dumps(stats, indent=2))
    elif not args.quiet:
        print(f"synced={stats['synced']} failed={stats['failed']}")
    return 0 if stats["failed"] == 0 else 1


def _cmd_recent(args: argparse.Namespace) -> int:
    with LedgerDB() as db:
        rows = db.recent_artifacts(kind=args.kind, repo=args.repo, limit=args.limit)
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    if not rows:
        print("No artifacts recorded yet.")
        return 0
    for r in rows:
        ext = r["external_id"][:10] if r["kind"] == "commit" else r["external_id"]
        title = (r.get("title") or "").replace("\n", " ")[:60]
        actor = _format_actor(r)
        print(f"{r['created_at']}  {r['kind']:<10}  {r['repo']} {ext:<10}  {actor}  {title}")
    return 0


def _cmd_session(args: argparse.Namespace) -> int:
    with LedgerDB() as db:
        sess, arts = db.session_artifacts(args.session_id)

    remote = args.remote or default_remote_url()
    if not sess and remote:
        try:
            entries = remote_session(remote, args.session_id)
        except Exception as exc:
            debug(f"remote session lookup failed: {exc}")
            entries = []
        if entries:
            rows = [_remote_entry_to_row(e, target=e.get("id", "")[:12]) for e in entries]
            first = rows[0]
            sess = {
                "session_id": first["session_id"],
                "agent": first["agent"],
                "agent_name": first["agent_name"],
                "model": first["model"],
                "provider": None,
                "session_file": None,
                "first_seen_at": rows[-1]["created_at"],
                "last_seen_at": first["created_at"],
            }
            arts = rows

    if args.json:
        print(json.dumps({"session": sess, "artifacts": arts}, indent=2))
        return 0 if sess else 1
    if not sess:
        print(f"Unknown session: {args.session_id}")
        return 1
    print(f"session:  {sess['session_id']}")
    print(f"agent:    {sess['agent']} ({sess.get('agent_name') or 'unnamed'})")
    if sess.get("model"):
        print(f"model:    {sess['model']} ({sess.get('provider') or '?'})")
    if sess.get("session_file"):
        print(f"log:      {sess['session_file']}")
    print(f"seen:     {sess['first_seen_at']} .. {sess['last_seen_at']}")
    print(f"artifacts ({len(arts)}):")
    for a in arts:
        ext = a["external_id"][:10] if a["kind"] == "commit" else a["external_id"]
        title = (a.get("title") or a.get("subject_hash", "")[:16]).replace("\n", " ")[:60]
        print(f"  {a['created_at']}  {a['kind']:<14}  {a['repo']} {ext:<12}  {title}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    target = args.entry
    p = Path(target)
    if p.exists():
        entry = json.loads(p.read_text(encoding="utf-8"))
    else:
        remote = args.remote or default_remote_url()
        if not remote:
            sys.stderr.write("agent-ledger: pass --remote URL or a local DSSE JSON file path\n")
            return 1
        entry = remote_get_entry(remote, target)

    result = verify_entry_offline(entry)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        status = "VERIFIED" if result["ok"] else "FAILED"
        print(f"{status}  entry={result['id']}")
        print(
            f"  id_ok={result['id_ok']}  sig_ok={result['sig_ok']}  "
            f"principal_ok={result['principal_ok']}"
        )
        print(f"  principal: {result['principal']}")
        print(f"  kind:      {result['kind']}")
        print(f"  session:   {result['actor'].get('session')}")
    return 0 if result["ok"] else 1


def _cmd_sessions(args: argparse.Namespace) -> int:
    with LedgerDB() as db:
        rows = db.list_sessions(limit=args.limit)
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    if not rows:
        print("No sessions recorded yet.")
        return 0
    for s in rows:
        name = s.get("agent_name") or s["agent"]
        model = s.get("model") or "-"
        print(
            f"{s['last_seen_at']}  {s['session_id'][:8]}  {name:<10}  {model:<18}  "
            f"commits={s['commits'] or 0} prs={s['prs'] or 0} issues={s['issues'] or 0}"
        )
    return 0


def _parse_blame_porcelain(output: str) -> list[tuple[str, int, str, str]]:
    lines: list[tuple[str, int, str, str]] = []
    commit_authors: dict[str, str] = {}
    cur_sha = ""
    cur_lineno = 0
    for raw in output.splitlines():
        if raw.startswith("\t"):
            lines.append((cur_sha, cur_lineno, commit_authors.get(cur_sha, "?"), raw[1:]))
        elif _BLAME_LINE_RE.match(raw):
            parts = raw.split()
            cur_sha = parts[0]
            cur_lineno = int(parts[2])
        elif raw.startswith("author "):
            commit_authors[cur_sha] = raw[len("author ") :]
    return lines


def _resolve_blame_agents(
    real_git: str,
    lines: list[tuple[str, int, str, str]],
    remote: str | None,
) -> dict[str, dict[str, Any] | None]:
    cache: dict[str, dict[str, Any] | None] = {}
    missing: dict[str, list[str]] = {}
    with LedgerDB() as db:
        for sha in {s for s, _, _, _ in lines}:
            if sha == _EMPTY_SHA:
                cache[sha] = None
                continue
            pid = git_patch_id(real_git, sha)
            rec = db.lookup_commit(sha, patch_id=pid)
            cache[sha] = rec
            if rec is None:
                hashes = [subject_hash(git_commit_uri(sha))]
                if pid:
                    hashes.append(subject_hash(git_patch_uri(pid)))
                missing[sha] = hashes

    # Single batched remote lookup for commits not in the local DB.
    if remote and missing:
        try:
            res_map = remote_lookup(remote, list({h for hs in missing.values() for h in hs}))
            for sha, hashes in missing.items():
                for h in hashes:
                    entries = res_map.get(h, [])
                    if entries:
                        cache[sha] = _remote_entry_to_row(entries[0], target=sha)
                        break
        except Exception as exc:
            debug(f"remote blame lookup failed: {exc}")
    return cache


def _cmd_blame(args: argparse.Namespace) -> int:
    real_git = find_real_binary("git", exclude_dir=os.environ.get("AGENT_LEDGER_SHIM_DIR"))
    if not real_git:
        sys.stderr.write("agent-ledger: git not found on PATH\n")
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
    cache = _resolve_blame_agents(real_git, lines, remote)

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
            who = f"{rec.get('agent_name') or rec['agent']}:{str(rec.get('session_id') or '')[:8]}"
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
        f"agent-ledger server listening on http://{args.host}:{args.port} (db={db_path})",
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
    principal: str | None = None
    github_key_match: bool | None = None
    remote_ok: bool | None = None

    if key_path:
        try:
            pubkey = read_pubkey_line(key_path)
            fp = ssh_pubkey_fingerprint(pubkey)
            with LedgerDB(db_path) as db:
                principal = resolve_or_detect_principal(db, pubkey)
            if principal.startswith("github:"):
                github_key_match = pubkey in _fetch_github_pubkeys(principal[7:])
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
        "fingerprint": fp,
        "principal": principal,
        "github_key_match": github_key_match,
    }
    if args.json:
        print(json.dumps(info, indent=2))
    else:
        print(f"db:          {db_path}")
        print(f"remote:      {remote or '(disabled)'} (ok={remote_ok})")
        print(f"signing_key: {key_path or 'MISSING'}")
        print(f"fingerprint: {fp or '-'}")
        print(f"principal:   {principal or '-'}")
        if github_key_match is not None:
            print(f"github_key:  {'matched' if github_key_match else 'NOT FOUND on GitHub'}")
    ok = bool(key_path and pubkey and (remote_ok is not False) and (github_key_match is not False))
    return 0 if ok else 1


def _cmd_status(args: argparse.Namespace) -> int:
    db_path = default_db_path()
    ctx = detect_context()
    with LedgerDB(db_path) as db:
        s_count = db.conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
        a_count = db.conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0]
        al_count = db.conn.execute("SELECT COUNT(*) FROM commit_aliases").fetchone()[0]
        unsynced = db.conn.execute(
            "SELECT COUNT(*) FROM artifacts WHERE synced_at IS NULL"
        ).fetchone()[0]

    info = {
        "db_path": str(db_path),
        "remote": default_remote_url(),
        "sessions": s_count,
        "artifacts": a_count,
        "unsynced": unsynced,
        "commit_aliases": al_count,
        "active_context": ctx.__dict__ if ctx else None,
        "git_on_path": shutil.which("git"),
        "gh_on_path": shutil.which("gh"),
    }
    if args.json:
        print(json.dumps(info, indent=2))
        return 0
    print(f"db:       {db_path}")
    print(f"remote:   {info['remote'] or '(local only)'}")
    print(
        f"counts:   sessions={s_count} artifacts={a_count} unsynced={unsynced} aliases={al_count}"
    )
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

    for name, content in [("git", git_shim), ("gh", gh_shim), ("agent-ledger", cli_shim)]:
        dest = bin_dir / name
        dest.write_text(content, encoding="utf-8")
        dest.chmod(dest.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        print(f"installed {dest}")

    return 0


def _render_git_shim(*, bin_dir: Path, src_dir: Path, python_bin: str) -> str:
    return f"""#!/bin/sh
# agent-ledger git shim (fast-path in sh, delegates mutating commands to Python)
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
  echo "agent-ledger: real git not found on PATH" >&2
  exit 127
fi

if [ -z "${{PI_SESSION_ID:-}}" ] && [ -z "${{AGENT_SESSION_ID:-}}" ] \
  && [ -z "${{CLAUDE_SESSION_ID:-}}" ]; then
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
    export AGENT_LEDGER_SHIM_DIR="$SHIM_DIR"
    export AGENT_LEDGER_REAL_GIT="$REAL_GIT"
    export PYTHONPATH="{src_dir}${{PYTHONPATH:+:$PYTHONPATH}}"
    exec "{python_bin}" -m agent_ledger.git_shim "$@"
    ;;
  *)
    exec "$REAL_GIT" "$@"
    ;;
esac
"""


def _render_gh_shim(*, bin_dir: Path, src_dir: Path, python_bin: str) -> str:
    return f"""#!/bin/sh
# agent-ledger gh shim (fast-path in sh, delegates issue/pr writes to Python)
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
  echo "agent-ledger: real gh not found on PATH" >&2
  exit 127
fi

if [ -z "${{PI_SESSION_ID:-}}" ] && [ -z "${{AGENT_SESSION_ID:-}}" ] \
  && [ -z "${{CLAUDE_SESSION_ID:-}}" ]; then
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
    export AGENT_LEDGER_SHIM_DIR="$SHIM_DIR"
    export AGENT_LEDGER_REAL_GH="$REAL_GH"
    export PYTHONPATH="{src_dir}${{PYTHONPATH:+:$PYTHONPATH}}"
    exec "{python_bin}" -m agent_ledger.gh_shim "$@"
    ;;
  *)
    exec "$REAL_GH" "$@"
    ;;
esac
"""


def _render_cli_shim(*, src_dir: Path, python_bin: str) -> str:
    return f"""#!/bin/sh
export PYTHONPATH="{src_dir}${{PYTHONPATH:+:$PYTHONPATH}}"
exec "{python_bin}" -m agent_ledger.cli "$@"
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agent-ledger", description="Tool-agnostic agent attribution ledger"
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    p_who = sub.add_parser("who", help="Look up which agent session created an artifact")
    p_who.add_argument(
        "target", help="Commit SHA/rev, GitHub URL, owner/repo#num, opaque URI, or 64-hex hash"
    )
    p_who.add_argument("--remote", help="Remote public ledger URL (default: $AGENT_LEDGER_REMOTE)")
    p_who.add_argument("--json", action="store_true")
    p_who.set_defaults(func=_cmd_who)

    p_att = sub.add_parser(
        "attest", help="Record a generic tool-agnostic attestation (e.g. linear:comment:<id>)"
    )
    p_att.add_argument("subject_uri", help="Canonical opaque URI, e.g. linear:issue:ENG-42")
    p_att.add_argument(
        "--kind",
        required=True,
        help="Free-form kind, e.g. linear.issue, linear.comment, slack.message",
    )
    p_att.add_argument("--namespace", help="Local grouping label (defaults to URI prefix)")
    p_att.add_argument("--title")
    p_att.add_argument("--url")
    p_att.add_argument("--alias-of", help="Previous canonical subject URI superseded by this one")
    p_att.add_argument("--ext", action="append", help="Extra key=value metadata")
    p_att.add_argument("--session", help="Session ID (when not inside an agent shell)")
    p_att.add_argument("--agent", help="Agent name (when not inside an agent shell)")
    p_att.add_argument("--name", help="Human-friendly agent identity, e.g. steve")
    p_att.add_argument("--model")
    p_att.add_argument("--json", action="store_true")
    p_att.set_defaults(func=_cmd_attest)

    p_sync = sub.add_parser(
        "sync", help="Sign pending local artifacts with SSH and publish to a public ledger"
    )
    p_sync.add_argument("--remote", help="Remote ledger URL (default: $AGENT_LEDGER_REMOTE)")
    p_sync.add_argument("--signing-key", help="Path to SSH signing key")
    p_sync.add_argument(
        "--principal", help="Principal identity, e.g. github:mattrobenolt or ssh:SHA256:..."
    )
    p_sync.add_argument("--limit", type=int, default=100)
    p_sync.add_argument("--quiet", action="store_true")
    p_sync.add_argument("--json", action="store_true")
    p_sync.set_defaults(func=_cmd_sync)

    p_recent = sub.add_parser("recent", help="List recent local agent-created artifacts")
    p_recent.add_argument("--kind")
    p_recent.add_argument("--repo", help="Substring filter on repo/namespace")
    p_recent.add_argument("--limit", type=int, default=20)
    p_recent.add_argument("--json", action="store_true")
    p_recent.set_defaults(func=_cmd_recent)

    p_sess = sub.add_parser("session", help="Show everything a session created")
    p_sess.add_argument("session_id", help="Full or prefix session ID")
    p_sess.add_argument("--remote", help="Remote public ledger URL (default: $AGENT_LEDGER_REMOTE)")
    p_sess.add_argument("--json", action="store_true")
    p_sess.set_defaults(func=_cmd_session)

    p_ver = sub.add_parser(
        "verify", help="Independently verify a DSSE entry's signature and principal key ownership"
    )
    p_ver.add_argument("entry", help="Entry ID (64-hex) or path to a local DSSE JSON file")
    p_ver.add_argument("--remote", help="Remote public ledger URL (default: $AGENT_LEDGER_REMOTE)")
    p_ver.add_argument("--json", action="store_true")
    p_ver.set_defaults(func=_cmd_verify)

    p_sessions = sub.add_parser("sessions", help="List recorded agent sessions")
    p_sessions.add_argument("--limit", type=int, default=20)
    p_sessions.add_argument("--json", action="store_true")
    p_sessions.set_defaults(func=_cmd_sessions)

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
    p_serve.add_argument("--db", default="~/.local/share/agent-ledger/public-server.db")
    p_serve.set_defaults(func=_cmd_serve)

    p_doc = sub.add_parser("doctor", help="Check signing key, principal, local DB, and remote")
    p_doc.add_argument("--json", action="store_true")
    p_doc.set_defaults(func=_cmd_doctor)

    p_status = sub.add_parser("status", help="Show ledger status and active environment")
    p_status.add_argument("--json", action="store_true")
    p_status.set_defaults(func=_cmd_status)

    p_install = sub.add_parser(
        "install", help="Install git, gh, and agent-ledger shims into a bin dir"
    )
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
