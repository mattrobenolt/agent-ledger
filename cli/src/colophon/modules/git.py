"""Git artifact module: URIs, local metadata, CLI views, and write-capture shim."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import click

from colophon.core.context import AgentContext, detect_context
from colophon.core.db import LedgerDB
from colophon.core.enrich import normalize_entry
from colophon.core.record import record_attestation
from colophon.core.spec import subject_hash
from colophon.core.sync import default_remote_url, remote_lookup
from colophon.core.util import debug, find_real_binary
from colophon.render import console, render_git_blame, render_git_log, render_who

_GITHUB_REMOTE_RE = re.compile(
    r"^(?:https?://[^/]+/|ssh://(?:[^@]+@)?[^/]+/|git@[^:]+:)(?P<owner>[^/]+)/(?P<repo>[^/]+?)(?:\.git)?/?$"
)
_BLAME_LINE_RE = re.compile(r"^[0-9a-f]{40} ")
_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_EMPTY_SHA = "0" * 40

TRACKED_SUBCOMMANDS = frozenset({"commit", "cherry-pick", "merge", "rebase", "revert", "am"})

_FLAGS_WITH_ARG = frozenset(
    {
        "-C",
        "-c",
        "--git-dir",
        "--work-tree",
        "--namespace",
        "--super-prefix",
        "--config-env",
        "--exec-path",
    }
)


def git_commit_uri(sha: str) -> str:
    return f"git:commit:{sha.lower()}"


def git_patch_uri(patch_id: str) -> str:
    return f"git:patch:{patch_id.lower()}"


def normalize_repo_url(url: str) -> str:
    """Normalize a git remote URL to `owner/repo` when possible."""
    url = url.strip()
    m = _GITHUB_REMOTE_RE.match(url)
    if m:
        return f"{m.group('owner')}/{m.group('repo')}"
    return url


def _git_cmd(real_git: str, git_dir: str | None, *args: str) -> list[str]:
    return [real_git, *(["--git-dir", git_dir] if git_dir else []), *args]


def git_output(
    real_git: str,
    args: list[str],
    *,
    cwd: str | None = None,
    git_dir: str | None = None,
) -> str | None:
    try:
        res = subprocess.run(
            _git_cmd(real_git, git_dir, *args),
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except OSError, subprocess.SubprocessError:
        return None
    if res.returncode != 0:
        return None
    return res.stdout.strip()


def git_repo_identity(real_git: str, *, cwd: str | None = None, git_dir: str | None = None) -> str:
    remote = git_output(real_git, ["remote", "get-url", "origin"], cwd=cwd, git_dir=git_dir)
    if remote:
        return normalize_repo_url(remote)
    top = git_output(real_git, ["rev-parse", "--show-toplevel"], cwd=cwd, git_dir=git_dir)
    if top:
        return top
    return cwd or str(Path.cwd())


def git_patch_id(
    real_git: str, sha: str, *, cwd: str | None = None, git_dir: str | None = None
) -> str | None:
    try:
        show = subprocess.run(
            _git_cmd(real_git, git_dir, "show", "--format=", sha),
            cwd=cwd,
            capture_output=True,
            timeout=5,
        )
        if show.returncode != 0 or not show.stdout:
            return None
        pid = subprocess.run(
            [real_git, "patch-id", "--stable"],
            input=show.stdout,
            capture_output=True,
            timeout=5,
        )
    except OSError, subprocess.SubprocessError:
        return None
    if pid.returncode != 0:
        return None
    line = pid.stdout.decode("utf-8", errors="replace").strip()
    return line.split()[0] if line else None


def enrich_commit(
    real_git: str | None, sha: str, *, cwd: str | None = None
) -> dict[str, str] | None:
    """Read local git commit metadata for `sha` if available in `cwd` (or current repo)."""
    if not real_git:
        return None
    subject = git_output(real_git, ["log", "-1", "--format=%s", sha], cwd=cwd)
    if subject is None:
        return None
    author = git_output(real_git, ["log", "-1", "--format=%an <%ae>", sha], cwd=cwd) or ""
    date = git_output(real_git, ["log", "-1", "--format=%cI", sha], cwd=cwd) or ""
    repo = git_repo_identity(real_git, cwd=cwd)
    return {"sha": sha, "repo": repo, "subject": subject, "author": author, "date": date}


def reverse_match_commit(
    target_hashes: set[str], *, search_dirs: list[str]
) -> dict[str, str] | None:
    """Scan recent commits in local git repos to match a blind `git:commit:<sha>` hash."""
    real_git = find_real_binary("git", exclude_dir=os.environ.get("COLOPHON_SHIM_DIR"))
    if not real_git or not target_hashes:
        return None

    seen_roots: set[str] = set()
    for d in search_dirs:
        if not d or not Path(d).is_dir():
            continue
        top = git_output(real_git, ["rev-parse", "--show-toplevel"], cwd=d)
        if not top or top in seen_roots:
            continue
        seen_roots.add(top)
        shas_raw = git_output(real_git, ["rev-list", "--max-count=500", "--all"], cwd=top)
        for sha in (shas_raw or "").splitlines():
            if subject_hash(git_commit_uri(sha)) in target_hashes:
                return enrich_commit(real_git, sha, cwd=top)
    return None


def parse_target(target: str) -> tuple[list[str], dict[str, Any] | None]:
    """Resolve a git commit SHA or local revision into candidate subject hashes and metadata."""
    real_git = find_real_binary("git", exclude_dir=os.environ.get("COLOPHON_SHIM_DIR"))
    if real_git and ":" not in target and "#" not in target and not target.startswith("http"):
        resolved = git_output(real_git, ["rev-parse", "--verify", f"{target}^{{commit}}"])
        if resolved:
            hashes = [subject_hash(git_commit_uri(resolved))]
            pid = git_patch_id(real_git, resolved)
            if pid:
                hashes.append(subject_hash(git_patch_uri(pid)))
            return hashes, enrich_commit(real_git, resolved)

    if _SHA40_RE.match(target):
        return [subject_hash(git_commit_uri(target))], enrich_commit(real_git, target)
    return [], None


name: str = "git"
local_key: str = "git"


def reverse_match(target_hashes: set[str], *, search_dirs: list[str]) -> dict[str, Any] | None:
    return reverse_match_commit(target_hashes, search_dirs=search_dirs)


def decorate_local(info: dict[str, Any], *, pubkey_line: str | None) -> dict[str, Any]:
    del pubkey_line
    return dict(info)


def parse_git_invocation(argv: list[str]) -> tuple[str | None, list[str], str | None, str | None]:
    """Return (subcommand, subcommand_args, effective_cwd, git_dir)."""
    cwd: str | None = None
    git_dir: str | None = None
    i = 0
    n = len(argv)

    while i < n:
        arg = argv[i]
        if arg == "--":
            return None, [], cwd, git_dir
        if arg in _FLAGS_WITH_ARG:
            val = argv[i + 1] if i + 1 < n else None
            if arg == "-C" and val:
                cwd = str(Path(cwd) / val) if cwd else val
            elif arg == "--git-dir" and val:
                git_dir = val
            i += 2
            continue
        if arg.startswith("-C") and len(arg) > 2:
            val = arg[2:]
            cwd = str(Path(cwd) / val) if cwd else val
            i += 1
            continue
        if arg.startswith("--git-dir="):
            git_dir = arg.split("=", 1)[1]
            i += 1
            continue
        if arg.startswith("-"):
            i += 1
            continue
        return arg, argv[i + 1 :], cwd, git_dir

    return None, [], cwd, git_dir


def _record_commit(
    ctx: AgentContext,
    real_git: str,
    sha: str,
    *,
    cwd: str | None,
    git_dir: str | None,
    relation: tuple[str, str] | None = None,
) -> None:
    patch_id = git_patch_id(real_git, sha, cwd=cwd, git_dir=git_dir)
    record_attestation(
        ctx,
        subject_uri=git_commit_uri(sha),
        alias_uris=[("hint:patch", git_patch_uri(patch_id))] if patch_id else None,
        relations=[relation] if relation else None,
    )


def _record_post_git(
    ctx: AgentContext,
    real_git: str,
    subcommand: str,
    sub_args: list[str],
    old_head: str | None,
    *,
    cwd: str | None,
    git_dir: str | None,
) -> None:
    new_head = git_output(real_git, ["rev-parse", "HEAD"], cwd=cwd, git_dir=git_dir)
    if not new_head or new_head == old_head:
        return

    if subcommand == "commit":
        rel = (
            ("amended_from", git_commit_uri(old_head))
            if ("--amend" in sub_args and old_head)
            else None
        )
        _record_commit(ctx, real_git, new_head, cwd=cwd, git_dir=git_dir, relation=rel)
        return

    if subcommand == "merge":
        # Only attest true merge commits (2+ parents); fast-forward merges pull existing commits.
        parents_line = (
            git_output(
                real_git, ["rev-list", "--parents", "-n", "1", new_head], cwd=cwd, git_dir=git_dir
            )
            or ""
        )
        if len(parents_line.split()) >= 3:
            _record_commit(ctx, real_git, new_head, cwd=cwd, git_dir=git_dir)
        return

    if subcommand in ("cherry-pick", "revert", "am"):
        base_ref = (
            git_output(real_git, ["rev-parse", "ORIG_HEAD"], cwd=cwd, git_dir=git_dir)
            if "--continue" in sub_args
            else old_head
        )
        rev_range = f"{base_ref}..{new_head}" if base_ref else new_head
        shas_raw = git_output(
            real_git, ["rev-list", "--max-count=50", rev_range], cwd=cwd, git_dir=git_dir
        )
        shas = [s for s in (shas_raw or "").splitlines() if s]
        picked_src: str | None = None
        if subcommand == "cherry-pick" and len(shas) == 1:
            picked = [a for a in sub_args if not a.startswith("-")]
            if len(picked) == 1:
                picked_src = git_output(
                    real_git,
                    ["rev-parse", "--verify", f"{picked[0]}^{{commit}}"],
                    cwd=cwd,
                    git_dir=git_dir,
                )
        for sha in shas:
            rel = (
                ("cherry_picked_from", git_commit_uri(picked_src))
                if (picked_src and len(shas) == 1)
                else None
            )
            _record_commit(ctx, real_git, sha, cwd=cwd, git_dir=git_dir, relation=rel)
        return

    if subcommand == "rebase":
        base_ref = (
            git_output(real_git, ["rev-parse", "ORIG_HEAD"], cwd=cwd, git_dir=git_dir)
            if "--continue" in sub_args
            else old_head
        )
        if not base_ref:
            return
        new_shas_raw = git_output(
            real_git,
            ["rev-list", "--max-count=50", f"{base_ref}..{new_head}"],
            cwd=cwd,
            git_dir=git_dir,
        )
        old_shas_raw = git_output(
            real_git,
            ["rev-list", "--max-count=50", f"{new_head}..{base_ref}"],
            cwd=cwd,
            git_dir=git_dir,
        )
        old_by_pid: dict[str, str] = {}
        for osha in (old_shas_raw or "").splitlines():
            pid = git_patch_id(real_git, osha, cwd=cwd, git_dir=git_dir)
            if pid:
                old_by_pid[pid] = osha
        for nsha in (new_shas_raw or "").splitlines():
            pid = git_patch_id(real_git, nsha, cwd=cwd, git_dir=git_dir)
            prev = old_by_pid.get(pid) if pid else None
            rel = ("rebased_from", git_commit_uri(prev)) if prev else None
            _record_commit(ctx, real_git, nsha, cwd=cwd, git_dir=git_dir, relation=rel)


def shim_main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    shim_dir = os.environ.get("COLOPHON_SHIM_DIR")
    real_git = os.environ.get("COLOPHON_REAL_GIT") or find_real_binary("git", exclude_dir=shim_dir)
    if not real_git:
        sys.stderr.write("colo: could not find real git binary on PATH\n")
        return 127

    ctx = detect_context()
    subcommand, sub_args, eff_cwd, git_dir = parse_git_invocation(args)

    if ctx is None or subcommand not in TRACKED_SUBCOMMANDS:
        os.execv(real_git, [real_git, *args])

    old_head = git_output(real_git, ["rev-parse", "HEAD"], cwd=eff_cwd, git_dir=git_dir)
    proc = subprocess.run([real_git, *args])

    if proc.returncode == 0:
        try:
            _record_post_git(
                ctx, real_git, subcommand, sub_args, old_head, cwd=eff_cwd, git_dir=git_dir
            )
        except Exception as exc:
            debug(f"git record failed: {exc}")

    return proc.returncode


def render_shim(*, bin_dir: Path | None = None) -> str:
    del bin_dir
    return """#!/bin/sh
# colophon git shim (static, store-path-free; delegates writes to `colo _shim git`)
set -e
SHIM_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

_new_path=""
_old_ifs="$IFS"
IFS=":"
for _d in $PATH; do
  if [ "$_d" != "$SHIM_DIR" ]; then
    _new_path="${_new_path:+${_new_path}:}$_d"
  fi
done
IFS="$_old_ifs"

REAL_GIT=$(PATH="$_new_path" command -v git 2>/dev/null || true)
if [ -z "$REAL_GIT" ]; then
  echo "colo: real git not found on PATH" >&2
  exit 127
fi
export PATH="$_new_path"

if [ "${_COLOPHON_ACTIVE:-}" = "1" ] || ( [ -z "${PI_SESSION_ID:-}" ] \
  && [ -z "${PI_ROAM_SESSION_ID:-}" ] && [ -z "${COLOPHON_SESSION_ID:-}" ] \
  && [ -z "${AGENT_SESSION_ID:-}" ] && [ -z "${CLAUDE_SESSION_ID:-}" ] ); then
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
    COLO_BIN="${COLOPHON_COLO_BIN:-$(command -v colo 2>/dev/null || true)}"
    if [ -z "$COLO_BIN" ]; then
      exec "$REAL_GIT" "$@"
    fi
    export _COLOPHON_ACTIVE=1
    export COLOPHON_SHIM_DIR="$SHIM_DIR"
    export COLOPHON_REAL_GIT="$REAL_GIT"
    exec "$COLO_BIN" _shim git "$@"
    ;;
  *)
    exec "$REAL_GIT" "$@"
    ;;
esac
"""


@click.group("git")
def git_group() -> None:
    """Git views enriched with Colophon provenance."""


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

    git_meta = enrich_commit(real_git, sha)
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


cli_group: click.Group | None = git_group


if __name__ == "__main__":
    raise SystemExit(shim_main())
