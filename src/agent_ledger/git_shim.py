"""Git shim: transparently records commits and rewrites for active agent sessions."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from .context import AgentContext, detect_context
from .db import LedgerDB
from .sync import spawn_background_sync
from .util import debug, find_real_binary, git_output, git_patch_id, git_repo_identity

TRACKED_SUBCOMMANDS = frozenset({"commit", "cherry-pick", "merge", "rebase", "revert", "am"})

# Global git flags that take a separate value argument.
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
    db: LedgerDB,
    ctx: AgentContext,
    real_git: str,
    sha: str,
    *,
    repo: str,
    branch: str | None,
    cwd: str | None,
    git_dir: str | None,
    subcommand: str,
) -> None:
    subject = git_output(real_git, ["log", "-1", "--format=%s", sha], cwd=cwd, git_dir=git_dir)
    patch_id = git_patch_id(real_git, sha, cwd=cwd, git_dir=git_dir)
    db.record_artifact(
        ctx,
        kind="commit",
        repo=repo,
        external_id=sha,
        title=subject,
        branch=branch,
        patch_id=patch_id,
        metadata={"via": f"git {subcommand}"},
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

    repo = git_repo_identity(real_git, cwd=cwd, git_dir=git_dir)
    branch = git_output(real_git, ["symbolic-ref", "--short", "HEAD"], cwd=cwd, git_dir=git_dir)

    with LedgerDB() as db:
        if subcommand == "commit":
            _record_commit(
                db,
                ctx,
                real_git,
                new_head,
                repo=repo,
                branch=branch,
                cwd=cwd,
                git_dir=git_dir,
                subcommand=subcommand,
            )
            if "--amend" in sub_args and old_head:
                db.record_commit_alias(
                    old_sha=old_head, new_sha=new_head, repo=repo, reason="amend"
                )
            return

        if subcommand in ("cherry-pick", "revert", "merge", "am"):
            rev_range = f"{old_head}..{new_head}" if old_head else new_head
            shas_raw = git_output(
                real_git, ["rev-list", "--max-count=50", rev_range], cwd=cwd, git_dir=git_dir
            )
            shas = [s for s in (shas_raw or "").splitlines() if s]
            for sha in shas:
                _record_commit(
                    db,
                    ctx,
                    real_git,
                    sha,
                    repo=repo,
                    branch=branch,
                    cwd=cwd,
                    git_dir=git_dir,
                    subcommand=subcommand,
                )
            # For single-commit cherry-pick, also alias the picked commit if we can resolve it
            if subcommand == "cherry-pick" and len(shas) == 1:
                picked = [a for a in sub_args if not a.startswith("-")]
                if len(picked) == 1:
                    src_sha = git_output(
                        real_git,
                        ["rev-parse", "--verify", f"{picked[0]}^{{commit}}"],
                        cwd=cwd,
                        git_dir=git_dir,
                    )
                    if src_sha:
                        db.record_commit_alias(
                            old_sha=src_sha, new_sha=shas[0], repo=repo, reason="cherry-pick"
                        )
            return

        if subcommand == "rebase" and old_head:
            # Record aliases by matching patch-ids between old_head's unmerged commits and new_head
            new_shas_raw = git_output(
                real_git,
                ["rev-list", "--max-count=50", f"{old_head}..{new_head}"],
                cwd=cwd,
                git_dir=git_dir,
            )
            old_shas_raw = git_output(
                real_git,
                ["rev-list", "--max-count=50", f"{new_head}..{old_head}"],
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
                if pid and pid in old_by_pid:
                    db.record_commit_alias(
                        old_sha=old_by_pid[pid], new_sha=nsha, repo=repo, reason="rebase"
                    )
                else:
                    _record_commit(
                        db,
                        ctx,
                        real_git,
                        nsha,
                        repo=repo,
                        branch=branch,
                        cwd=cwd,
                        git_dir=git_dir,
                        subcommand=subcommand,
                    )


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    shim_dir = os.environ.get("AGENT_LEDGER_SHIM_DIR")
    real_git = os.environ.get("AGENT_LEDGER_REAL_GIT") or find_real_binary(
        "git", exclude_dir=shim_dir
    )
    if not real_git:
        sys.stderr.write("agent-ledger: could not find real git binary on PATH\n")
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
            spawn_background_sync()
        except Exception as exc:
            debug(f"git record failed: {exc}")

    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
