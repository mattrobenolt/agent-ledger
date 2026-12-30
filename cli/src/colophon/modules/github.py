"""GitHub artifact module: URLs, key lookup, CLI enrichment, and gh write-capture shim."""

from __future__ import annotations

import contextlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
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
from colophon.render import render_gh_list

from .git import git_commit_uri, git_output, git_patch_id, git_patch_uri

_GITHUB_URL_RE = re.compile(
    r"https?://github\.com/(?P<owner>[^/\s]+)/(?P<repo>[^/\s]+)/(?P<kind>issues|pull)/(?P<number>\d+)(?:#(?P<fragment>[^\s]+))?"
)
_REPO_REF_RE = re.compile(r"^(?P<repo>[^:/\s]+/[^#\s]+)#(?P<num>\d+)(?::(?P<frag>[^\s]+))?$")
_REF_RE = re.compile(r"^(?P<repo>[^:/\s]+/[^#\s]+)#(?P<num>\d+)$")

TRACKED_PAIRS = frozenset(
    {
        ("issue", "create"),
        ("issue", "comment"),
        ("pr", "create"),
        ("pr", "comment"),
        ("pr", "review"),
        ("pr", "merge"),
        ("stack", "submit"),
        ("stack", "merge"),
        ("stack", "rebase"),
        ("stack", "sync"),
    }
)

name: str = "github"
local_key: str = "github"


def parse_github_url(text: str) -> dict[str, str] | None:
    """Extract the first GitHub issue/PR URL from text."""
    urls = parse_github_urls(text)
    return urls[0] if urls else None


def parse_github_urls(text: str) -> list[dict[str, str]]:
    """Extract all unique GitHub issue/PR/comment URLs from text in order."""
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for m in _GITHUB_URL_RE.finditer(text):
        url = m.group(0)
        if url in seen:
            continue
        seen.add(url)
        raw_kind = m.group("kind")
        fragment = m.group("fragment") or ""
        if fragment.startswith(("issuecomment-", "discussion_r")):
            kind = "comment"
            ext_id = f"#{m.group('number')}:{fragment}"
        elif fragment.startswith("pullrequestreview-"):
            kind = "review"
            ext_id = f"#{m.group('number')}:{fragment}"
        else:
            kind = "pr" if raw_kind == "pull" else "issue"
            ext_id = f"#{m.group('number')}"

        out.append(
            {
                "kind": kind,
                "repo": f"{m.group('owner')}/{m.group('repo')}",
                "number": m.group("number"),
                "external_id": ext_id,
                "url": url,
            }
        )
    return out


def github_subject_uri(kind: str, repo: str, external_id: str) -> str:
    repo_norm = repo.strip().lower()
    ext = external_id.strip()
    if ":" in ext:
        num, frag = ext.split(":", 1)
        num = num.lstrip("#")
        return f"github:{kind}:{repo_norm}#{num}:{frag}"
    num = ext.lstrip("#")
    return f"github:{kind}:{repo_norm}#{num}"


def fetch_github_pubkeys(username: str) -> set[str]:
    """Client-side helper to bind an opaque SSH signer key to a GitHub username."""
    keys: set[str] = set()
    headers = {"User-Agent": "colophon/0.1"}

    req1 = urllib.request.Request(f"https://github.com/{username}.keys", headers=headers)
    with (
        contextlib.suppress(OSError, urllib.error.URLError),
        urllib.request.urlopen(req1, timeout=10.0) as resp,
    ):
        for line in resp.read().decode("utf-8", errors="replace").splitlines():
            parts = line.strip().split()
            if len(parts) >= 2:
                keys.add(f"{parts[0]} {parts[1]}")

    req2 = urllib.request.Request(
        f"https://api.github.com/users/{username}/ssh_signing_keys",
        headers={**headers, "Accept": "application/vnd.github+json"},
    )
    with (
        contextlib.suppress(OSError, urllib.error.URLError, ValueError),
        urllib.request.urlopen(req2, timeout=10.0) as resp,
    ):
        for item in json.loads(resp.read().decode("utf-8")):
            raw = str(item.get("key") or "").strip().split()
            if len(raw) >= 2:
                keys.add(f"{raw[0]} {raw[1]}")

    return keys


def _enrich_issue_comment(
    real_gh: str, repo: str, number: str, comment_id: str
) -> dict[str, Any] | None:
    try:
        res = subprocess.run(
            [real_gh, "api", f"repos/{repo}/issues/comments/{comment_id}"],
            capture_output=True,
            text=True,
            timeout=8,
        )
    except OSError, subprocess.SubprocessError:
        return None
    if res.returncode != 0 or not res.stdout.strip():
        return None
    with contextlib.suppress(json.JSONDecodeError):
        data = json.loads(res.stdout)
        user = data.get("user")
        login = user.get("login") if isinstance(user, dict) else None
        body = " ".join(str(data.get("body") or "").split())
        snippet = body[:80] + "…" if len(body) > 80 else body
        return {
            "kind": "comment",
            "repo": repo,
            "number": int(number),
            "node_id": data.get("node_id"),
            "title": snippet,
            "state": "COMMENT",
            "author": login,
            "url": data.get("html_url"),
        }
    return None


def enrich_ref(target: str) -> dict[str, Any] | None:
    """Enrich a GitHub PR/issue/comment URL or `owner/repo#num` using the caller's `gh` CLI."""
    real_gh = find_real_binary("gh", exclude_dir=os.environ.get("COLOPHON_SHIM_DIR"))
    if not real_gh:
        return None

    parsed = parse_github_url(target)
    if parsed:
        repo = parsed["repo"]
        number = parsed["number"]
        if parsed["kind"] == "comment" and ":issuecomment-" in parsed["external_id"]:
            cid = parsed["external_id"].split(":issuecomment-", 1)[1]
            if cid.isdigit():
                comment_info = _enrich_issue_comment(real_gh, repo, number, cid)
                if comment_info:
                    return comment_info
        kinds = ["pr"] if parsed["kind"] == "pr" else ["issue"]
    elif m := _REF_RE.match(target.strip()):
        repo = m.group("repo")
        number = m.group("num")
        kinds = ["pr", "issue"]
    else:
        return None

    for kind in kinds:
        try:
            res = subprocess.run(
                [
                    real_gh,
                    kind,
                    "view",
                    number,
                    "-R",
                    repo,
                    "--json",
                    "number,title,state,author,url,id",
                ],
                capture_output=True,
                text=True,
                timeout=8,
            )
        except OSError, subprocess.SubprocessError:
            return None
        if res.returncode == 0 and res.stdout.strip():
            with contextlib.suppress(json.JSONDecodeError):
                data = json.loads(res.stdout)
                author = data.get("author")
                login = author.get("login") if isinstance(author, dict) else None
                return {
                    "kind": kind,
                    "repo": repo,
                    "number": data.get("number") or int(number),
                    "node_id": data.get("id"),
                    "title": data.get("title"),
                    "state": data.get("state"),
                    "author": login,
                    "url": data.get("url"),
                }
    return None


def parse_target(target: str) -> tuple[list[str], dict[str, Any] | None]:
    """Resolve a GitHub URL or `owner/repo#num` into candidate hashes and metadata."""
    t = target.strip()
    gh = parse_github_url(t)
    if gh:
        uri = github_subject_uri(gh["kind"], gh["repo"], gh["external_id"])
        hashes = [subject_hash(uri)]
    else:
        m = _REPO_REF_RE.match(t)
        if not m:
            return [], None
        repo = m.group("repo").lower()
        num = m.group("num")
        frag = m.group("frag")
        if frag:
            hashes = [
                subject_hash(f"github:comment:{repo}#{num}:{frag}"),
                subject_hash(f"github:review:{repo}#{num}:{frag}"),
            ]
        else:
            hashes = [
                subject_hash(f"github:pr:{repo}#{num}"),
                subject_hash(f"github:issue:{repo}#{num}"),
            ]

    info = enrich_ref(target)
    if info and info.get("node_id"):
        node_hash = subject_hash(f"github:node:{info['node_id']}")
        if node_hash not in hashes:
            hashes.insert(0, node_hash)
    return hashes, info


def reverse_match(target_hashes: set[str], *, search_dirs: list[str]) -> dict[str, Any] | None:
    del target_hashes, search_dirs
    return None


def decorate_local(info: dict[str, Any], *, pubkey_line: str | None) -> dict[str, Any]:
    gh_enriched = dict(info)
    author = gh_enriched.get("author")
    if author and pubkey_line and default_remote_url() is not None:
        gh_enriched["author_key_verified"] = pubkey_line in fetch_github_pubkeys(str(author))
    return gh_enriched


def parse_gh_command(argv: list[str]) -> tuple[str | None, str | None]:
    words: list[str] = []
    i = 0
    while i < len(argv) and len(words) < 2:
        arg = argv[i]
        if arg.startswith("-"):
            if arg in ("-R", "--repo") and i + 1 < len(argv):
                i += 2
                continue
            i += 1
            continue
        words.append(arg)
        i += 1
    if len(words) < 2:
        return (words[0] if words else None), None
    return words[0], words[1]


def extract_flag_value(
    argv: list[str], long_flag: str, short_flag: str | None = None
) -> str | None:
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == long_flag or (short_flag and arg == short_flag):
            return argv[i + 1] if i + 1 < len(argv) else None
        if arg.startswith(f"{long_flag}="):
            return arg.split("=", 1)[1]
        if short_flag and arg.startswith(short_flag) and len(arg) > len(short_flag):
            return arg[len(short_flag) :]
        i += 1
    return None


def _positional_target(args: list[str]) -> str | None:
    positionals: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-R", "--repo", "-t", "--subject", "-b", "--body", "-F", "--body-file"):
            i += 2
            continue
        if not arg.startswith("-"):
            positionals.append(arg)
        i += 1
    return positionals[2] if len(positionals) > 2 else None


def _append_comment(body: str, marker: str) -> str:
    if "<!-- colophon:" in body:
        return body
    if not body:
        return marker
    sep = "\n\n" if not body.endswith("\n") else "\n"
    return f"{body}{sep}{marker}"


def _write_temp_body(src: str, marker: str) -> str:
    content = sys.stdin.read() if src == "-" else Path(src).read_text(encoding="utf-8")
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".md", delete=False) as tf:
        tf.write(_append_comment(content, marker))
        return tf.name


def inject_attribution_comment(argv: list[str], ctx: AgentContext) -> tuple[list[str], list[str]]:
    """Opt-in HTML comment injection (off by default to preserve sealed confidentiality)."""
    if os.environ.get("COLOPHON_INJECT_COMMENT", "0") != "1":
        return list(argv), []

    marker = ctx.html_comment()
    out = list(argv)
    temp_files: list[str] = []

    for i, arg in enumerate(out):
        if arg in ("--body", "-b") and i + 1 < len(out):
            out[i + 1] = _append_comment(out[i + 1], marker)
            return out, temp_files
        if arg.startswith("--body="):
            out[i] = f"--body={_append_comment(arg.split('=', 1)[1], marker)}"
            return out, temp_files
        if arg.startswith("-b") and len(arg) > 2:
            out[i] = f"-b{_append_comment(arg[2:], marker)}"
            return out, temp_files
        if arg in ("--body-file", "-F") and i + 1 < len(out):
            path = _write_temp_body(out[i + 1], marker)
            temp_files.append(path)
            out[i + 1] = path
            return out, temp_files
        if arg.startswith("--body-file="):
            path = _write_temp_body(arg.split("=", 1)[1], marker)
            temp_files.append(path)
            out[i] = f"--body-file={path}"
            return out, temp_files

    return out, temp_files


def _fetch_node_id(real_gh: str, kind: str, url: str) -> str | None:
    if kind not in ("pr", "issue"):
        return None
    try:
        res = subprocess.run(
            [real_gh, kind, "view", url, "--json", "id"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=6,
        )
    except OSError, subprocess.SubprocessError:
        return None
    if res.returncode != 0 or not res.stdout.strip():
        return None
    with contextlib.suppress(json.JSONDecodeError):
        nid = str(json.loads(res.stdout).get("id") or "")
        return nid or None
    return None


def _record_pr_merge(real_gh: str, args: list[str], ctx: AgentContext) -> None:
    """Link a GitHub squash/merge commit SHA back to the merged PR (immutable node ID + locator)."""
    repo_flag = extract_flag_value(args, "--repo", "-R")
    pr_ref = _positional_target(args)

    cmd = [real_gh, "pr", "view"]
    if pr_ref:
        cmd.append(pr_ref)
    if repo_flag:
        cmd.extend(["-R", repo_flag])
    cmd.extend(["--json", "id,url,mergeCommit"])

    res = subprocess.run(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=10
    )
    if res.returncode != 0 or not res.stdout.strip():
        return
    data = json.loads(res.stdout)
    url = str(data.get("url") or "")
    node_id = str(data.get("id") or "")
    merge_sha = str((data.get("mergeCommit") or {}).get("oid") or "")
    parsed = parse_github_url(url)
    if not parsed or not merge_sha:
        return

    pr_uri = github_subject_uri("pr", parsed["repo"], parsed["external_id"])
    rels: list[tuple[str, str]] = [("squashed_from", pr_uri)]
    if node_id:
        rels.insert(0, ("squashed_from", f"github:node:{node_id}"))
    record_attestation(
        ctx,
        subject_uri=git_commit_uri(merge_sha),
        relations=rels,
    )


def _record_pr_review_fallback(real_gh: str, args: list[str], ctx: AgentContext) -> None:
    """Capture `gh pr review --approve` when gh prints no URL to stdout."""
    repo_flag = extract_flag_value(args, "--repo", "-R")
    pr_ref = _positional_target(args)
    cmd = [real_gh, "pr", "view"]
    if pr_ref:
        cmd.append(pr_ref)
    if repo_flag:
        cmd.extend(["-R", repo_flag])
    cmd.extend(["--json", "url,reviews"])

    res = subprocess.run(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=10
    )
    if res.returncode != 0 or not res.stdout.strip():
        return
    data = json.loads(res.stdout)
    url = str(data.get("url") or "")
    parsed = parse_github_url(url)
    reviews = data.get("reviews") or []
    if not parsed or not reviews:
        return
    latest = reviews[-1]
    rev_id = str(latest.get("id") or "")
    if rev_id:
        record_attestation(
            ctx,
            subject_uri=f"github:node:{rev_id}",
            alias_uris=[
                (
                    "locator",
                    github_subject_uri(
                        "review", parsed["repo"], f"{parsed['external_id']}:{rev_id}"
                    ),
                )
            ],
        )


def _snapshot_local_branches(real_git: str | None) -> dict[str, str]:
    if not real_git:
        return {}
    out = git_output(
        real_git, ["for-each-ref", "--format=%(refname:short) %(objectname)", "refs/heads"]
    )
    branches: dict[str, str] = {}
    for line in (out or "").splitlines():
        parts = line.split()
        if len(parts) == 2:
            branches[parts[0]] = parts[1]
    return branches


def _record_stack_rewrites(real_git: str | None, before: dict[str, str], ctx: AgentContext) -> None:
    """Record rebased commits across branches after `gh stack rebase` or `gh stack sync`."""
    if not real_git or not before:
        return
    after = _snapshot_local_branches(real_git)
    recorded_shas: set[str] = set()

    for branch, new_sha in after.items():
        old_sha = before.get(branch)
        if not old_sha or old_sha == new_sha:
            continue
        # Skip fast-forwards (pulled remote commits are not newly authored rewrites).
        ff = subprocess.run(
            [real_git, "merge-base", "--is-ancestor", old_sha, new_sha],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        if ff.returncode == 0:
            continue

        new_raw = git_output(real_git, ["rev-list", "--max-count=50", f"{old_sha}..{new_sha}"])
        old_raw = git_output(real_git, ["rev-list", "--max-count=50", f"{new_sha}..{old_sha}"])
        old_by_pid: dict[str, str] = {}
        for osha in (old_raw or "").splitlines():
            pid = git_patch_id(real_git, osha)
            if pid:
                old_by_pid[pid] = osha

        for nsha in (new_raw or "").splitlines():
            if nsha in recorded_shas:
                continue
            recorded_shas.add(nsha)
            pid = git_patch_id(real_git, nsha)
            prev = old_by_pid.get(pid) if pid else None
            if prev:
                record_attestation(
                    ctx,
                    subject_uri=git_commit_uri(nsha),
                    alias_uris=[("hint:patch", git_patch_uri(pid))] if pid else None,
                    relations=[("rebased_from", git_commit_uri(prev))],
                )


def _record_stack_merge(real_gh: str, stdout_text: str, ctx: AgentContext) -> None:
    """Link each merged PR in `gh stack merge` output to its mergeCommit SHA."""
    for parsed in parse_github_urls(stdout_text):
        if parsed["kind"] != "pr":
            continue
        res = subprocess.run(
            [real_gh, "pr", "view", parsed["url"], "--json", "id,url,mergeCommit"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=10,
        )
        if res.returncode != 0 or not res.stdout.strip():
            continue
        data = json.loads(res.stdout)
        node_id = str(data.get("id") or "")
        merge_sha = str((data.get("mergeCommit") or {}).get("oid") or "")
        if not merge_sha:
            continue
        pr_uri = github_subject_uri("pr", parsed["repo"], parsed["external_id"])
        rels: list[tuple[str, str]] = [("squashed_from", pr_uri)]
        if node_id:
            rels.insert(0, ("squashed_from", f"github:node:{node_id}"))
        record_attestation(ctx, subject_uri=git_commit_uri(merge_sha), relations=rels)


def shim_main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    shim_dir = os.environ.get("COLOPHON_SHIM_DIR")
    real_gh = os.environ.get("COLOPHON_REAL_GH") or find_real_binary("gh", exclude_dir=shim_dir)
    if not real_gh:
        sys.stderr.write("colo: could not find real gh binary on PATH\n")
        return 127

    ctx = detect_context()
    noun, verb = parse_gh_command(args)

    if ctx is None or (noun, verb) not in TRACKED_PAIRS:
        os.execv(real_gh, [real_gh, *args])

    if (noun, verb) == ("pr", "merge"):
        proc = subprocess.run([real_gh, *args])
        if proc.returncode == 0:
            try:
                _record_pr_merge(real_gh, args, ctx)
            except Exception as exc:
                debug(f"gh pr merge record failed: {exc}")
        return proc.returncode

    if (noun, verb) in (("stack", "rebase"), ("stack", "sync")):
        real_git = find_real_binary("git", exclude_dir=shim_dir)
        before = _snapshot_local_branches(real_git)
        proc = subprocess.run([real_gh, *args])
        if proc.returncode == 0:
            try:
                _record_stack_rewrites(real_git, before, ctx)
            except Exception as exc:
                debug(f"gh stack {verb} record failed: {exc}")
        return proc.returncode

    modified_args, temp_files = inject_attribution_comment(args, ctx)
    try:
        proc = subprocess.run([real_gh, *modified_args], stdout=subprocess.PIPE)
    finally:
        for path in temp_files:
            with contextlib.suppress(OSError):
                Path(path).unlink()

    if proc.stdout:
        sys.stdout.buffer.write(proc.stdout)
        sys.stdout.buffer.flush()

    if proc.returncode == 0:
        try:
            stdout_text = proc.stdout.decode("utf-8", errors="replace")
            if (noun, verb) == ("stack", "merge"):
                _record_stack_merge(real_gh, stdout_text, ctx)
            elif (noun, verb) == ("stack", "submit"):
                for parsed in parse_github_urls(stdout_text):
                    locator_uri = github_subject_uri(
                        parsed["kind"], parsed["repo"], parsed["external_id"]
                    )
                    node_id = _fetch_node_id(real_gh, parsed["kind"], parsed["url"])
                    if node_id:
                        record_attestation(
                            ctx,
                            subject_uri=f"github:node:{node_id}",
                            alias_uris=[("locator", locator_uri)],
                        )
                    else:
                        record_attestation(ctx, subject_uri=locator_uri)
            else:
                parsed = parse_github_url(stdout_text)
                if parsed:
                    locator_uri = github_subject_uri(
                        parsed["kind"], parsed["repo"], parsed["external_id"]
                    )
                    node_id = _fetch_node_id(real_gh, parsed["kind"], parsed["url"])
                    if node_id:
                        record_attestation(
                            ctx,
                            subject_uri=f"github:node:{node_id}",
                            alias_uris=[("locator", locator_uri)],
                        )
                    else:
                        record_attestation(ctx, subject_uri=locator_uri)
                elif (noun, verb) == ("pr", "review"):
                    _record_pr_review_fallback(real_gh, args, ctx)
        except Exception as exc:
            debug(f"gh record failed: {exc}")

    return proc.returncode


def render_shim(*, bin_dir: Path | None = None) -> str:
    del bin_dir
    return """#!/bin/sh
# colophon gh shim (static, store-path-free; delegates writes to `colo _shim gh`)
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

REAL_GH=$(PATH="$_new_path" command -v gh 2>/dev/null || true)
if [ -z "$REAL_GH" ]; then
  echo "colo: real gh not found on PATH" >&2
  exit 127
fi
export PATH="$_new_path"

if [ "${_COLOPHON_ACTIVE:-}" = "1" ] || ( [ -z "${PI_SESSION_ID:-}" ] \
  && [ -z "${PI_ROAM_SESSION_ID:-}" ] && [ -z "${COLOPHON_SESSION_ID:-}" ] \
  && [ -z "${AGENT_SESSION_ID:-}" ] && [ -z "${CLAUDE_SESSION_ID:-}" ] ); then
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

case "${_w1}:${_w2}" in
  issue:create|issue:comment|pr:create|pr:comment|pr:review|pr:merge|stack:submit|stack:merge|stack:rebase|stack:sync)
    COLO_BIN="${COLOPHON_COLO_BIN:-$(command -v colo 2>/dev/null || true)}"
    if [ -z "$COLO_BIN" ]; then
      exec "$REAL_GH" "$@"
    fi
    export _COLOPHON_ACTIVE=1
    export COLOPHON_SHIM_DIR="$SHIM_DIR"
    export COLOPHON_REAL_GH="$REAL_GH"
    exec "$COLO_BIN" _shim gh "$@"
    ;;
  *)
    exec "$REAL_GH" "$@"
    ;;
esac
"""


def _batch_resolve_github_items(
    kind: str,
    raw_items: list[dict[str, Any]],
    remote: str | None,
) -> list[dict[str, Any]]:
    """Batch-resolve Colophon provenance for a list of GitHub PRs or issues."""
    item_hashes: list[list[str]] = []
    for item in raw_items:
        hashes: list[str] = []
        nid = str(item.get("id") or "")
        if nid:
            hashes.append(subject_hash(f"github:node:{nid}"))
        parsed = parse_github_url(str(item.get("url") or ""))
        if parsed:
            hashes.append(
                subject_hash(github_subject_uri(kind, parsed["repo"], parsed["external_id"]))
            )
        item_hashes.append(hashes)

    resolved: list[dict[str, Any] | None] = [None] * len(raw_items)
    missing_indices: list[int] = []

    with LedgerDB() as db:
        for idx, hashes in enumerate(item_hashes):
            for h in hashes:
                entries = db.lookup_hash(h)
                if entries:
                    resolved[idx] = normalize_entry(entries[0], source="cache")
                    break
            if resolved[idx] is None and hashes:
                missing_indices.append(idx)

        if remote and missing_indices:
            all_hashes = list({h for idx in missing_indices for h in item_hashes[idx]})[:100]
            try:
                res_map = remote_lookup(remote, all_hashes)
                for idx in missing_indices:
                    for h in item_hashes[idx]:
                        entries = res_map.get(h, [])
                        if entries:
                            env = entries[0].get("envelope")
                            if isinstance(env, dict):
                                db.put_entry(env, synced=True)
                            resolved[idx] = normalize_entry(entries[0], source="remote")
                            break
            except Exception as exc:
                debug(f"remote gh list lookup failed: {exc}")

    enriched: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_items):
        author = item.get("author")
        login = author.get("login") if isinstance(author, dict) else None
        enriched.append(
            {
                "number": item.get("number"),
                "state": item.get("state"),
                "author": login,
                "title": item.get("title"),
                "url": item.get("url"),
                "node_id": item.get("id"),
                "provenance": resolved[idx],
            }
        )
    return enriched


def _run_gh_list(
    kind: str,
    *,
    repo: str | None,
    state: str,
    limit: int,
    remote: str | None,
    as_json: bool,
) -> None:
    real_gh = find_real_binary("gh", exclude_dir=os.environ.get("COLOPHON_SHIM_DIR"))
    if not real_gh:
        raise click.ClickException("gh not found on PATH")
    cmd = [
        real_gh,
        kind,
        "list",
        "--state",
        state,
        "--limit",
        str(limit),
        "--json",
        "number,title,state,author,url,id",
    ]
    if repo:
        cmd.extend(["-R", repo])
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        sys.stderr.write(res.stderr)
        raise SystemExit(res.returncode)

    raw_items = json.loads(res.stdout or "[]")
    remote_url = remote or default_remote_url()
    enriched = _batch_resolve_github_items(kind, raw_items, remote_url)
    if as_json:
        click.echo(json.dumps(enriched, indent=2))
        return
    if not enriched:
        click.echo(f"No {kind}s found.")
        return
    render_gh_list(kind, enriched)


@click.group("gh")
def gh_group() -> None:
    """GitHub views enriched with Colophon provenance."""


@gh_group.group("pr")
def gh_pr_group() -> None:
    """Pull request commands."""


@gh_pr_group.command("list")
@click.option("-R", "--repo", default=None, help="Repository (owner/repo).")
@click.option("--state", default="open", show_default=True)
@click.option("-n", "--limit", default=20, type=int, show_default=True)
@click.option("--remote", default=None, help="Remote Colophon URL.")
@click.option("--json", "as_json", is_flag=True)
def gh_pr_list(repo: str | None, state: str, limit: int, remote: str | None, as_json: bool) -> None:
    """List pull requests annotated with Colophon agent provenance."""
    _run_gh_list("pr", repo=repo, state=state, limit=limit, remote=remote, as_json=as_json)


@gh_group.group("issue")
def gh_issue_group() -> None:
    """Issue commands."""


@gh_issue_group.command("list")
@click.option("-R", "--repo", default=None, help="Repository (owner/repo).")
@click.option("--state", default="open", show_default=True)
@click.option("-n", "--limit", default=20, type=int, show_default=True)
@click.option("--remote", default=None, help="Remote Colophon URL.")
@click.option("--json", "as_json", is_flag=True)
def gh_issue_list(
    repo: str | None, state: str, limit: int, remote: str | None, as_json: bool
) -> None:
    """List issues annotated with Colophon agent provenance."""
    _run_gh_list("issue", repo=repo, state=state, limit=limit, remote=remote, as_json=as_json)


cli_group: click.Group | None = gh_group


if __name__ == "__main__":
    raise SystemExit(shim_main())
