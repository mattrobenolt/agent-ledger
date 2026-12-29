"""Shared helpers for binary resolution, repo normalization, and GitHub URL parsing."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

_GITHUB_REMOTE_RE = re.compile(
    r"^(?:https?://[^/]+/|ssh://(?:[^@]+@)?[^/]+/|git@[^:]+:)(?P<owner>[^/]+)/(?P<repo>[^/]+?)(?:\.git)?/?$"
)

_GITHUB_URL_RE = re.compile(
    r"https?://github\.com/(?P<owner>[^/\s]+)/(?P<repo>[^/\s]+)/(?P<kind>issues|pull)/(?P<number>\d+)(?:#(?P<fragment>[^\s]+))?"
)


def debug(message: str) -> None:
    if os.environ.get("AGENT_LEDGER_DEBUG") == "1":
        sys.stderr.write(f"agent-ledger: {message}\n")


def find_real_binary(name: str, *, exclude_dir: str | None = None) -> str | None:
    """Resolve `name` on PATH while skipping `exclude_dir` (the shim directory)."""
    raw_path = os.environ.get("PATH", "")
    exclude_resolved = Path(exclude_dir).resolve() if exclude_dir else None

    filtered: list[str] = []
    for entry in raw_path.split(os.pathsep):
        if not entry:
            continue
        if exclude_resolved is not None:
            try:
                if Path(entry).resolve() == exclude_resolved:
                    continue
            except OSError:
                pass
        filtered.append(entry)

    return shutil.which(name, path=os.pathsep.join(filtered))


def normalize_repo_url(url: str) -> str:
    """Normalize a git remote URL to `owner/repo` when possible."""
    url = url.strip()
    m = _GITHUB_REMOTE_RE.match(url)
    if m:
        return f"{m.group('owner')}/{m.group('repo')}"
    return url


def parse_github_url(text: str) -> dict[str, str] | None:
    """Extract the first GitHub issue/PR URL from text."""
    m = _GITHUB_URL_RE.search(text)
    if not m:
        return None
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

    return {
        "kind": kind,
        "repo": f"{m.group('owner')}/{m.group('repo')}",
        "number": m.group("number"),
        "external_id": ext_id,
        "url": m.group(0),
    }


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
