"""gh shim: transparently injects attribution comments and records PRs/issues/comments."""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from .context import AgentContext, detect_context
from .db import LedgerDB
from .spec import git_commit_uri, github_subject_uri
from .sync import spawn_background_sync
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
    """Return the first two positional words (e.g. ('pr', 'create'))."""
    words: list[str] = []
    i = 0
    while i < len(argv) and len(words) < 2:
        arg = argv[i]
        if arg.startswith("-"):
            # Skip known global flags that take an argument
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


def _append_comment(body: str, marker: str) -> str:
    if "<!-- agent-ledger:" in body:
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
    """Inject an attribution comment into --body/-b or --body-file/-F."""
    if os.environ.get("AGENT_LEDGER_INJECT_COMMENT", "1") == "0":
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


def _record_pr_merge(real_gh: str, args: list[str], ctx: AgentContext) -> None:
    """Link a GitHub squash/merge commit SHA back to the merged PR."""
    repo_flag = extract_flag_value(args, "--repo", "-R")
    # Positional arg after `pr merge` (optional PR number/URL/branch)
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
    pr_ref = positionals[2] if len(positionals) > 2 else None

    cmd = [real_gh, "pr", "view"]
    if pr_ref:
        cmd.append(pr_ref)
    if repo_flag:
        cmd.extend(["-R", repo_flag])
    cmd.extend(["--json", "url,mergeCommit,title"])

    res = subprocess.run(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=10
    )
    if res.returncode != 0 or not res.stdout.strip():
        return
    data = json.loads(res.stdout)
    url = str(data.get("url") or "")
    merge_sha = str((data.get("mergeCommit") or {}).get("oid") or "")
    parsed = parse_github_url(url)
    if not parsed or not merge_sha:
        return

    pr_uri = github_subject_uri("pr", parsed["repo"], parsed["external_id"])
    with LedgerDB() as db:
        db.record_artifact(
            ctx,
            kind="commit",
            repo=parsed["repo"],
            external_id=merge_sha,
            subject_uri=git_commit_uri(merge_sha),
            url=url,
            title=data.get("title"),
            alias_of_uri=pr_uri,
            metadata={"via": "gh pr merge"},
        )


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    shim_dir = os.environ.get("AGENT_LEDGER_SHIM_DIR")
    real_gh = os.environ.get("AGENT_LEDGER_REAL_GH") or find_real_binary("gh", exclude_dir=shim_dir)
    if not real_gh:
        sys.stderr.write("agent-ledger: could not find real gh binary on PATH\n")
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
                spawn_background_sync()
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

    # Always write gh's exact stdout back to the caller.
    if proc.stdout:
        sys.stdout.buffer.write(proc.stdout)
        sys.stdout.buffer.flush()

    if proc.returncode == 0:
        try:
            stdout_text = proc.stdout.decode("utf-8", errors="replace")
            parsed = parse_github_url(stdout_text)
            if parsed:
                title = extract_flag_value(args, "--title", "-t")
                with LedgerDB() as db:
                    db.record_artifact(
                        ctx,
                        kind=parsed["kind"],
                        repo=parsed["repo"],
                        external_id=parsed["external_id"],
                        url=parsed["url"],
                        title=title,
                        metadata={"via": f"gh {noun} {verb}"},
                    )
                spawn_background_sync()
        except Exception as exc:
            debug(f"gh record failed: {exc}")

    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
