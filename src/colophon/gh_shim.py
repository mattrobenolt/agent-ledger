"""gh shim: records DSSE attestations for PRs, issues, comments, reviews, and squash merges."""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from .context import AgentContext, detect_context
from .record import record_attestation
from .spec import git_commit_uri, github_subject_uri
from .util import debug, find_real_binary, parse_github_url

TRACKED_PAIRS = frozenset(
    {
        ("issue", "create"),
        ("issue", "comment"),
        ("pr", "create"),
        ("pr", "comment"),
        ("pr", "review"),
        ("pr", "merge"),
    }
)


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


def main(argv: list[str] | None = None) -> int:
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


if __name__ == "__main__":
    raise SystemExit(main())
