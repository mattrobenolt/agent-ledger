"""gh shim: transparently injects attribution comments and records PRs/issues/comments."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile

from .context import AgentContext, detect_context
from .db import LedgerDB
from .util import find_real_binary, parse_github_url

TRACKED_PAIRS = frozenset({
    ("issue", "create"),
    ("issue", "comment"),
    ("pr", "create"),
    ("pr", "comment"),
    ("pr", "review"),
})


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


def extract_flag_value(argv: list[str], long_flag: str, short_flag: str | None = None) -> str | None:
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


def inject_attribution_comment(argv: list[str], ctx: AgentContext) -> tuple[list[str], list[str]]:
    """
    Inject an HTML attribution comment into --body/-b or --body-file/-F if present.
    Returns (modified_argv, temp_files_to_cleanup).
    """
    if os.environ.get("AGENT_LEDGER_INJECT_COMMENT", "1") == "0":
        return list(argv), []

    marker = ctx.html_comment()
    out = list(argv)
    temp_files: list[str] = []

    i = 0
    while i < len(out):
        arg = out[i]
        if arg in ("--body", "-b") and i + 1 < len(out):
            out[i + 1] = _append_comment(out[i + 1], marker)
            return out, temp_files
        if arg.startswith("--body="):
            val = arg.split("=", 1)[1]
            out[i] = f"--body={_append_comment(val, marker)}"
            return out, temp_files
        if arg.startswith("-b") and len(arg) > 2:
            val = arg[2:]
            out[i] = f"-b{_append_comment(val, marker)}"
            return out, temp_files
        if arg in ("--body-file", "-F") and i + 1 < len(out):
            src = out[i + 1]
            content = sys.stdin.read() if src == "-" else Path(src).read_text(encoding="utf-8")
            tf = tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".md", delete=False)
            try:
                tf.write(_append_comment(content, marker))
            finally:
                tf.close()
            temp_files.append(tf.name)
            out[i + 1] = tf.name
            return out, temp_files
        if arg.startswith("--body-file="):
            src = arg.split("=", 1)[1]
            content = sys.stdin.read() if src == "-" else Path(src).read_text(encoding="utf-8")
            tf = tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".md", delete=False)
            try:
                tf.write(_append_comment(content, marker))
            finally:
                tf.close()
            temp_files.append(tf.name)
            out[i] = f"--body-file={tf.name}"
            return out, temp_files
        i += 1

    return out, temp_files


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

    modified_args, temp_files = inject_attribution_comment(args, ctx)
    try:
        proc = subprocess.run([real_gh, *modified_args], stdout=subprocess.PIPE)
    finally:
        for path in temp_files:
            try:
                os.unlink(path)
            except OSError:
                pass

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
        except Exception as exc:
            if os.environ.get("AGENT_LEDGER_DEBUG") == "1":
                sys.stderr.write(f"agent-ledger: gh record failed: {exc}\n")

    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
