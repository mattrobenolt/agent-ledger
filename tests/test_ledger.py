"""End-to-end tests for agent-ledger shims, SQLite store, and CLI."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import pytest

from agent_ledger.server import make_server
from agent_ledger.signing import read_pubkey_line, ssh_pubkey_fingerprint

REPO_ROOT = Path(__file__).resolve().parents[1]
SESSION_ID = "01a2bed0-17d6-73af-a989-4ce2a8ed5504"


def _make_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _fake_gh_script(gh_log: Path) -> str:
    return f"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

args = sys.argv[1:]
body_file_contents = None
for i, a in enumerate(args):
    if a in ("--body-file", "-F") and i + 1 < len(args):
        body_file_contents = Path(args[i + 1]).read_text(encoding="utf-8")
    elif a.startswith("--body-file="):
        body_file_contents = Path(a.split("=", 1)[1]).read_text(encoding="utf-8")

Path({str(gh_log)!r}).write_text(
    json.dumps({{"args": args, "body_file_contents": body_file_contents}})
)

if os.environ.get("FAKE_GH_FAIL") == "1":
    sys.stderr.write("simulated gh failure\\n")
    sys.exit(42)

if args[:2] == ["issue", "create"]:
    print("https://github.com/acme/widgets/issues/42")
elif args[:2] == ["pr", "create"]:
    print("https://github.com/acme/widgets/pull/99")
elif args[:2] == ["issue", "comment"]:
    print("https://github.com/acme/widgets/issues/42#issuecomment-123456")
elif args[:2] == ["pr", "list"]:
    print("#99\\tFix widget")
elif args[:2] == ["pr", "merge"]:
    print("Squashed and merged pull request #99")
elif args[:2] == ["pr", "view"]:
    print(json.dumps({{
        "url": "https://github.com/acme/widgets/pull/99",
        "title": "Add feature",
        "mergeCommit": {{"oid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},
    }}))
"""


@dataclass
class Harness:
    root: Path
    shim_dir: Path
    fake_bin: Path
    db_path: Path
    repo_dir: Path
    gh_log: Path

    def env(self, *, agent: bool = True, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = dict(os.environ)
        for key in list(env):
            if key.startswith(("PI_", "AGENT_", "CLAUDE_")) or key == "AI_AGENT":
                del env[key]
        env["PATH"] = f"{self.shim_dir}:{self.fake_bin}:{env.get('PATH', '')}"
        env["AGENT_LEDGER_DB"] = str(self.db_path)
        env["AGENT_LEDGER_REMOTE"] = "off"
        env["AGENT_LEDGER_DEBUG"] = "1"
        if agent:
            env.update(
                {
                    "PI_SESSION_ID": SESSION_ID,
                    "AI_AGENT": "pi",
                    "PI_MODEL": "gemini-4-neon",
                    "PI_PROVIDER": "google",
                    "AGENT_NAME": "steve",
                }
            )
        if extra:
            env.update(extra)
        return env

    def run(
        self,
        cmd: list[str],
        *,
        cwd: Path | None = None,
        agent: bool = True,
        extra: dict[str, str] | None = None,
        check: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            cmd,
            cwd=cwd or self.repo_dir,
            env=self.env(agent=agent, extra=extra),
            capture_output=True,
            text=True,
            check=check,
        )


@pytest.fixture
def harness(tmp_path: Path) -> Harness:
    shim_dir = tmp_path / "shims"
    fake_bin = tmp_path / "fake_bin"
    fake_bin.mkdir()
    repo_dir = tmp_path / "demo-repo"
    repo_dir.mkdir()
    gh_log = tmp_path / "fake_gh_log.json"

    res = subprocess.run(
        [sys.executable, "-m", "agent_ledger.cli", "install", "--bin-dir", str(shim_dir)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "installed" in res.stdout

    _make_executable(fake_bin / "gh", _fake_gh_script(gh_log))

    h = Harness(
        root=tmp_path,
        shim_dir=shim_dir,
        fake_bin=fake_bin,
        db_path=tmp_path / "ledger.db",
        repo_dir=repo_dir,
        gh_log=gh_log,
    )
    for cmd in (
        ["git", "init", "-b", "main"],
        ["git", "config", "user.name", "Matt"],
        ["git", "config", "user.email", "matt@example.com"],
        ["git", "remote", "add", "origin", "git@github.com:acme/widgets.git"],
    ):
        h.run(cmd, agent=False)
    return h


def test_human_commit_is_not_recorded(harness: Harness) -> None:
    (harness.repo_dir / "README.md").write_text("human line\n", encoding="utf-8")
    harness.run(["git", "add", "README.md"], agent=False)
    harness.run(["git", "commit", "-m", "human init"], agent=False)

    res = harness.run(["agent-ledger", "who", "HEAD", "--json"], agent=False, check=False)
    assert res.returncode == 1
    assert json.loads(res.stdout) == []


def test_agent_commit_amend_and_blame(harness: Harness) -> None:
    (harness.repo_dir / "app.txt").write_text("line 1 from human\n", encoding="utf-8")
    harness.run(["git", "add", "app.txt"], agent=False)
    harness.run(["git", "commit", "-m", "human base"], agent=False)

    # Agent commit via git -C from outside the repo.
    (harness.repo_dir / "app.txt").write_text(
        "line 1 from human\nline 2 from steve\n", encoding="utf-8"
    )
    harness.run(
        ["git", "-C", str(harness.repo_dir), "add", "app.txt"], cwd=harness.root, agent=True
    )
    harness.run(
        ["git", "-C", str(harness.repo_dir), "commit", "-m", "agent adds line 2"],
        cwd=harness.root,
        agent=True,
    )

    sha1 = harness.run(["git", "rev-parse", "HEAD"], agent=False).stdout.strip()
    who1 = json.loads(harness.run(["agent-ledger", "who", sha1, "--json"]).stdout)
    assert len(who1) == 1
    assert who1[0]["repo"] == "acme/widgets"
    assert who1[0]["agent_name"] == "steve"
    assert who1[0]["session_id"] == SESSION_ID

    # Amend resolves back to the original session via alias.
    harness.run(["git", "commit", "--amend", "-m", "agent adds line 2 (amended)"], agent=True)
    sha2 = harness.run(["git", "rev-parse", "HEAD"], agent=False).stdout.strip()
    assert sha1 != sha2

    who2 = json.loads(harness.run(["agent-ledger", "who", sha2, "--json"]).stdout)
    assert len(who2) == 1
    assert who2[0]["agent_name"] == "steve"

    blame = json.loads(harness.run(["agent-ledger", "blame", "app.txt", "--json"]).stdout)
    assert len(blame) == 2
    assert blame[0]["agent"] is None
    assert blame[1]["agent"]["agent_name"] == "steve"


def test_rebase_preserves_attribution_via_patch_id(harness: Harness) -> None:
    (harness.repo_dir / "base.txt").write_text("base\n", encoding="utf-8")
    harness.run(["git", "add", "base.txt"], agent=False)
    harness.run(["git", "commit", "-m", "base"], agent=False)

    harness.run(["git", "checkout", "-b", "feat"], agent=False)
    (harness.repo_dir / "feat.txt").write_text("agent feature\n", encoding="utf-8")
    harness.run(["git", "add", "feat.txt"], agent=True)
    harness.run(["git", "commit", "-m", "feat work"], agent=True)
    orig_sha = harness.run(["git", "rev-parse", "HEAD"], agent=False).stdout.strip()

    harness.run(["git", "checkout", "main"], agent=False)
    (harness.repo_dir / "main2.txt").write_text("main advance\n", encoding="utf-8")
    harness.run(["git", "add", "main2.txt"], agent=False)
    harness.run(["git", "commit", "-m", "main advance"], agent=False)

    # Human rebases feat onto main outside an agent session: SHA changes, patch-id matches.
    harness.run(["git", "checkout", "feat"], agent=False)
    harness.run(["git", "rebase", "main"], agent=False)
    rebased_sha = harness.run(["git", "rev-parse", "HEAD"], agent=False).stdout.strip()
    assert orig_sha != rebased_sha

    who = json.loads(harness.run(["agent-ledger", "who", rebased_sha, "--json"]).stdout)
    assert len(who) == 1
    assert who[0]["agent_name"] == "steve"
    assert who[0]["resolved_via"] == "patch_id"


def test_gh_issue_pr_comment_injection_and_lookup(harness: Harness) -> None:
    res = harness.run(
        ["gh", "issue", "create", "--title", "Fix flaky test", "--body", "Repro steps here"]
    )
    assert res.stdout.strip() == "https://github.com/acme/widgets/issues/42"

    gh_call = json.loads(harness.gh_log.read_text(encoding="utf-8"))
    body_idx = gh_call["args"].index("--body") + 1
    expected_marker = (
        f"<!-- agent-ledger: session={SESSION_ID} agent=pi name=steve model=gemini-4-neon -->"
    )
    assert expected_marker in gh_call["args"][body_idx]

    by_ref = json.loads(harness.run(["agent-ledger", "who", "acme/widgets#42", "--json"]).stdout)
    assert len(by_ref) == 1
    assert by_ref[0]["kind"] == "issue"
    assert by_ref[0]["title"] == "Fix flaky test"

    by_url = json.loads(
        harness.run(
            ["agent-ledger", "who", "https://github.com/acme/widgets/issues/42", "--json"]
        ).stdout
    )
    assert len(by_url) == 1

    # --body-file reads the caller's file but leaves it untouched.
    body_file = harness.root / "pr_body.md"
    body_file.write_text("PR description", encoding="utf-8")
    res_pr = harness.run(["gh", "pr", "create", "-t", "Add feature", "-F", str(body_file)])
    assert res_pr.stdout.strip() == "https://github.com/acme/widgets/pull/99"
    assert body_file.read_text(encoding="utf-8") == "PR description"

    gh_pr_call = json.loads(harness.gh_log.read_text(encoding="utf-8"))
    assert "<!-- agent-ledger:" in gh_pr_call["body_file_contents"]

    res_c = harness.run(["gh", "issue", "comment", "42", "-b", "Investigating"])
    assert "#issuecomment-123456" in res_c.stdout

    sess = json.loads(harness.run(["agent-ledger", "session", "01a2bed0", "--json"]).stdout)
    assert len(sess["artifacts"]) == 3
    assert {a["kind"] for a in sess["artifacts"]} == {"issue", "pr", "comment"}

    # Failed gh preserves exit code; read-only gh passes through.
    res_fail = harness.run(
        ["gh", "issue", "create", "--title", "Nope", "--body", "Nope"],
        extra={"FAKE_GH_FAIL": "1"},
        check=False,
    )
    assert res_fail.returncode == 42

    res_list = harness.run(["gh", "pr", "list"])
    assert "#99" in res_list.stdout


def test_multi_machine_dsse_sync_and_remote_lookup(harness: Harness) -> None:
    key_path = harness.root / "id_ed25519"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path), "-q"],
        check=True,
    )
    pubkey = read_pubkey_line(key_path)
    principal = f"ssh:{ssh_pubkey_fingerprint(pubkey)}"

    srv_db = harness.root / "public_server.db"
    httpd, store = make_server("127.0.0.1", 0, srv_db)
    port = httpd.server_address[1]
    remote_url = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()

    try:
        # Machine A commits code and attests a tool-agnostic Linear comment.
        (harness.repo_dir / "code.py").write_text("print('hello from steve')\n", encoding="utf-8")
        harness.run(["git", "add", "code.py"], agent=True)
        harness.run(["git", "commit", "-m", "steve writes code"], agent=True)
        commit_sha = harness.run(["git", "rev-parse", "HEAD"], agent=False).stdout.strip()

        harness.run(
            [
                "agent-ledger",
                "attest",
                "linear:comment:lin-999",
                "--kind",
                "linear.comment",
                "--title",
                "Triaged",
            ],
            agent=True,
        )

        sync_res = harness.run(
            [
                "agent-ledger",
                "sync",
                "--remote",
                remote_url,
                "--signing-key",
                str(key_path),
                "--principal",
                principal,
                "--json",
            ],
            agent=False,
        )
        assert json.loads(sync_res.stdout) == {"synced": 2, "failed": 0}

        # Machine B has an empty local DB and resolves via the public ledger.
        machine_b_db = harness.root / "machine_b.db"
        who_lin = json.loads(
            harness.run(
                [
                    "agent-ledger",
                    "who",
                    "linear:comment:lin-999",
                    "--remote",
                    remote_url,
                    "--json",
                ],
                agent=False,
                extra={"AGENT_LEDGER_DB": str(machine_b_db)},
            ).stdout
        )
        assert len(who_lin) == 1
        assert who_lin[0]["agent_name"] == "steve"
        assert who_lin[0]["kind"] == "linear.comment"
        assert who_lin[0]["verified"]

        blame_b = json.loads(
            harness.run(
                ["agent-ledger", "blame", "code.py", "--remote", remote_url, "--json"],
                agent=False,
                extra={"AGENT_LEDGER_DB": str(machine_b_db)},
            ).stdout
        )
        assert len(blame_b) == 1
        assert blame_b[0]["sha"] == commit_sha
        assert blame_b[0]["agent"]["agent_name"] == "steve"
        assert blame_b[0]["agent"]["verified"]

        # Remote session lookup + offline verify from empty DB
        remote_sess = json.loads(
            harness.run(
                ["agent-ledger", "session", "01a2bed0", "--remote", remote_url, "--json"],
                agent=False,
                extra={"AGENT_LEDGER_DB": str(machine_b_db)},
            ).stdout
        )
        assert len(remote_sess["artifacts"]) == 2

        entry_id_to_verify = who_lin[0]["entry_id"]
        verify_out = json.loads(
            harness.run(
                ["agent-ledger", "verify", entry_id_to_verify, "--remote", remote_url, "--json"],
                agent=False,
                extra={"AGENT_LEDGER_DB": str(machine_b_db)},
            ).stdout
        )
        assert verify_out["ok"] is True
        assert verify_out["sig_ok"] is True
        assert verify_out["principal_ok"] is True
    finally:
        httpd.shutdown()
        httpd.server_close()
        store.close()


def test_gh_pr_squash_merge_bridges_commit_to_pr(harness: Harness) -> None:
    key_path = harness.root / "id_ed25519"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path), "-q"],
        check=True,
    )
    principal = f"ssh:{ssh_pubkey_fingerprint(read_pubkey_line(key_path))}"

    httpd, store = make_server("127.0.0.1", 0, harness.root / "merge_server.db")
    remote_url = f"http://127.0.0.1:{httpd.server_address[1]}"
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    try:
        harness.run(["gh", "pr", "create", "-t", "Add feature", "-b", "Desc"], agent=True)
        harness.run(["gh", "pr", "merge", "99", "--squash"], agent=True)
        harness.run(
            [
                "agent-ledger",
                "sync",
                "--remote",
                remote_url,
                "--signing-key",
                str(key_path),
                "--principal",
                principal,
            ],
            agent=False,
        )

        # Fresh machine looks up the GitHub squash merge commit SHA -> resolves via public ledger
        squash_sha = "a" * 40
        machine_b_db = harness.root / "machine_b_merge.db"
        who = json.loads(
            harness.run(
                ["agent-ledger", "who", squash_sha, "--remote", remote_url, "--json"],
                agent=False,
                extra={"AGENT_LEDGER_DB": str(machine_b_db)},
            ).stdout
        )
        assert len(who) >= 1
        assert who[0]["agent_name"] == "steve"
        assert who[0]["verified"] is True
    finally:
        httpd.shutdown()
        httpd.server_close()
        store.close()


def test_background_auto_sync_and_parallel_agents(harness: Harness) -> None:
    key_path = harness.root / "id_ed25519"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path), "-q"],
        check=True,
    )
    principal = f"ssh:{ssh_pubkey_fingerprint(read_pubkey_line(key_path))}"

    httpd, store = make_server("127.0.0.1", 0, harness.root / "parallel_server.db")
    remote_url = f"http://127.0.0.1:{httpd.server_address[1]}"
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    try:
        # 8 parallel agent processes attesting simultaneously with background auto-sync enabled
        def _worker(idx: int) -> None:
            harness.run(
                [
                    "agent-ledger",
                    "attest",
                    f"linear:comment:parallel-{idx}",
                    "--kind",
                    "linear.comment",
                ],
                agent=True,
                extra={
                    "PI_SESSION_ID": f"sess-parallel-{idx:02d}",
                    "AGENT_NAME": f"worker-{idx}",
                    "AGENT_LEDGER_REMOTE": remote_url,
                    "AGENT_LEDGER_SIGNING_KEY": str(key_path),
                    "AGENT_LEDGER_PRINCIPAL": principal,
                },
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(_worker, range(8)))

        # Wait up to 5s for background syncs to finish landing all 8 entries
        machine_b_db = harness.root / "machine_b_parallel.db"
        deadline = time.monotonic() + 5.0
        found = 0
        while time.monotonic() < deadline:
            found = 0
            for idx in range(8):
                res = harness.run(
                    [
                        "agent-ledger",
                        "who",
                        f"linear:comment:parallel-{idx}",
                        "--remote",
                        remote_url,
                        "--json",
                    ],
                    agent=False,
                    extra={"AGENT_LEDGER_DB": str(machine_b_db)},
                    check=False,
                )
                if res.returncode == 0 and json.loads(res.stdout):
                    found += 1
            if found == 8:
                break
            time.sleep(0.2)

        assert found == 8, f"expected 8 auto-synced entries, got {found}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        store.close()
