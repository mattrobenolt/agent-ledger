"""End-to-end tests for agent-ledger shims, SQLite store, and CLI."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
BIN_CLI = REPO_ROOT / "bin" / "agent-ledger"
sys.path.insert(0, str(REPO_ROOT / "src"))

from agent_ledger.server import make_server
from agent_ledger.signing import read_pubkey_line, ssh_pubkey_fingerprint


def _make_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


class TestAgentLedger(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.shim_dir = self.root / "shims"
        self.fake_bin = self.root / "fake_bin"
        self.fake_bin.mkdir()
        self.db_path = self.root / "ledger.db"
        self.repo_dir = self.root / "demo-repo"
        self.repo_dir.mkdir()

        # Install shims into temp shim_dir
        res = subprocess.run(
            [str(BIN_CLI), "install", "--bin-dir", str(self.shim_dir)],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("installed", res.stdout)

        # Create a fake `gh` binary that records received args + body-file contents and prints a URL
        self.gh_log = self.root / "fake_gh_log.json"
        _make_executable(
            self.fake_bin / "gh",
            f"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

args = sys.argv[1:]
body_file_contents = None
for i, a in enumerate(args):
    if a in ("--body-file", "-F") and i + 1 < len(args):
        body_file_contents = Path(args[i + 1]).read_text(encoding="utf-8")
    elif a.startswith("--body-file="):
        body_file_contents = Path(a.split("=", 1)[1]).read_text(encoding="utf-8")

Path({str(self.gh_log)!r}).write_text(json.dumps({{"args": args, "body_file_contents": body_file_contents}}))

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
""",
        )

        # Initialize a clean git repo using real git
        self._run(["git", "init", "-b", "main"], cwd=self.repo_dir, agent=False)
        self._run(["git", "config", "user.name", "Matt"], cwd=self.repo_dir, agent=False)
        self._run(["git", "config", "user.email", "matt@example.com"], cwd=self.repo_dir, agent=False)
        self._run(["git", "remote", "add", "origin", "git@github.com:acme/widgets.git"], cwd=self.repo_dir, agent=False)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _env(self, *, agent: bool = True, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = dict(os.environ)
        # Strip any ambient agent vars from the test runner itself
        for k in list(env):
            if k.startswith(("PI_", "AGENT_", "CLAUDE_")) or k == "AI_AGENT":
                del env[k]
        # Prepend shim_dir then fake_bin ahead of system PATH
        env["PATH"] = f"{self.shim_dir}:{self.fake_bin}:{env.get('PATH', '')}"
        env["AGENT_LEDGER_DB"] = str(self.db_path)
        env["AGENT_LEDGER_DEBUG"] = "1"
        if agent:
            env["PI_SESSION_ID"] = "01a2bed0-17d6-73af-a989-4ce2a8ed5504"
            env["AI_AGENT"] = "pi"
            env["PI_MODEL"] = "gemini-4-neon"
            env["PI_PROVIDER"] = "google"
            env["AGENT_NAME"] = "steve"
        if extra:
            env.update(extra)
        return env

    def _run(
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
            env=self._env(agent=agent, extra=extra),
            capture_output=True,
            text=True,
            check=check,
        )

    def test_human_commit_is_not_recorded(self) -> None:
        (self.repo_dir / "README.md").write_text("human line\n", encoding="utf-8")
        self._run(["git", "add", "README.md"], agent=False)
        self._run(["git", "commit", "-m", "human init"], agent=False)

        res = self._run(["agent-ledger", "who", "HEAD", "--json"], agent=False, check=False)
        self.assertEqual(res.returncode, 1)
        self.assertEqual(json.loads(res.stdout), [])

    def test_agent_commit_amend_and_blame(self) -> None:
        # 1. Human commit
        (self.repo_dir / "app.txt").write_text("line 1 from human\n", encoding="utf-8")
        self._run(["git", "add", "app.txt"], agent=False)
        self._run(["git", "commit", "-m", "human base"], agent=False)

        # 2. Agent commit via git -C from outside the repo
        (self.repo_dir / "app.txt").write_text("line 1 from human\nline 2 from steve\n", encoding="utf-8")
        self._run(["git", "-C", str(self.repo_dir), "add", "app.txt"], cwd=self.root, agent=True)
        self._run(["git", "-C", str(self.repo_dir), "commit", "-m", "agent adds line 2"], cwd=self.root, agent=True)

        sha1 = self._run(["git", "rev-parse", "HEAD"], agent=False).stdout.strip()
        who1 = json.loads(self._run(["agent-ledger", "who", sha1, "--json"]).stdout)
        self.assertEqual(len(who1), 1)
        self.assertEqual(who1[0]["repo"], "acme/widgets")
        self.assertEqual(who1[0]["agent_name"], "steve")
        self.assertEqual(who1[0]["session_id"], "01a2bed0-17d6-73af-a989-4ce2a8ed5504")

        # 3. Amend commit as a different session / or human amend should still resolve via alias
        self._run(["git", "commit", "--amend", "-m", "agent adds line 2 (amended)"], agent=True)
        sha2 = self._run(["git", "rev-parse", "HEAD"], agent=False).stdout.strip()
        self.assertNotEqual(sha1, sha2)

        who2 = json.loads(self._run(["agent-ledger", "who", sha2, "--json"]).stdout)
        self.assertEqual(len(who2), 1)
        self.assertEqual(who2[0]["agent_name"], "steve")

        # 4. Blame shows human on line 1, steve on line 2
        blame = json.loads(self._run(["agent-ledger", "blame", "app.txt", "--json"]).stdout)
        self.assertEqual(len(blame), 2)
        self.assertIsNone(blame[0]["agent"])
        self.assertEqual(blame[1]["agent"]["agent_name"], "steve")

    def test_rebase_preserves_attribution_via_patch_id(self) -> None:
        # Base commit
        (self.repo_dir / "base.txt").write_text("base\n", encoding="utf-8")
        self._run(["git", "add", "base.txt"], agent=False)
        self._run(["git", "commit", "-m", "base"], agent=False)

        # Feature branch: agent makes a commit
        self._run(["git", "checkout", "-b", "feat"], agent=False)
        (self.repo_dir / "feat.txt").write_text("agent feature\n", encoding="utf-8")
        self._run(["git", "add", "feat.txt"], agent=True)
        self._run(["git", "commit", "-m", "feat work"], agent=True)
        orig_sha = self._run(["git", "rev-parse", "HEAD"], agent=False).stdout.strip()

        # Advance main as human
        self._run(["git", "checkout", "main"], agent=False)
        (self.repo_dir / "main2.txt").write_text("main advance\n", encoding="utf-8")
        self._run(["git", "add", "main2.txt"], agent=False)
        self._run(["git", "commit", "-m", "main advance"], agent=False)

        # Human rebases feat onto main (outside agent session!) -> SHA changes, patch-id matches!
        self._run(["git", "checkout", "feat"], agent=False)
        self._run(["git", "rebase", "main"], agent=False)
        rebased_sha = self._run(["git", "rev-parse", "HEAD"], agent=False).stdout.strip()
        self.assertNotEqual(orig_sha, rebased_sha)

        who = json.loads(self._run(["agent-ledger", "who", rebased_sha, "--json"]).stdout)
        self.assertEqual(len(who), 1)
        self.assertEqual(who[0]["agent_name"], "steve")
        self.assertEqual(who[0]["resolved_via"], "patch_id")

    def test_gh_issue_pr_comment_injection_and_lookup(self) -> None:
        # 1. gh issue create with --body
        res = self._run(["gh", "issue", "create", "--title", "Fix flaky test", "--body", "Repro steps here"], agent=True)
        self.assertEqual(res.stdout.strip(), "https://github.com/acme/widgets/issues/42")

        gh_call = json.loads(self.gh_log.read_text(encoding="utf-8"))
        body_idx = gh_call["args"].index("--body") + 1
        self.assertIn("<!-- agent-ledger: session=01a2bed0-17d6-73af-a989-4ce2a8ed5504 agent=pi name=steve model=gemini-4-neon -->", gh_call["args"][body_idx])

        # Lookup by owner/repo#num and by URL
        by_ref = json.loads(self._run(["agent-ledger", "who", "acme/widgets#42", "--json"]).stdout)
        self.assertEqual(len(by_ref), 1)
        self.assertEqual(by_ref[0]["kind"], "issue")
        self.assertEqual(by_ref[0]["title"], "Fix flaky test")

        by_url = json.loads(self._run(["agent-ledger", "who", "https://github.com/acme/widgets/issues/42", "--json"]).stdout)
        self.assertEqual(len(by_url), 1)

        # 2. gh pr create with --body-file (caller's file must remain untouched!)
        body_file = self.root / "pr_body.md"
        body_file.write_text("PR description", encoding="utf-8")
        res_pr = self._run(["gh", "pr", "create", "-t", "Add feature", "-F", str(body_file)], agent=True)
        self.assertEqual(res_pr.stdout.strip(), "https://github.com/acme/widgets/pull/99")
        self.assertEqual(body_file.read_text(encoding="utf-8"), "PR description")

        gh_pr_call = json.loads(self.gh_log.read_text(encoding="utf-8"))
        self.assertIn("<!-- agent-ledger:", gh_pr_call["body_file_contents"])

        # 3. gh issue comment
        res_c = self._run(["gh", "issue", "comment", "42", "-b", "Investigating"], agent=True)
        self.assertIn("#issuecomment-123456", res_c.stdout)

        # 4. Session query shows all 3 artifacts
        sess = json.loads(self._run(["agent-ledger", "session", "01a2bed0", "--json"]).stdout)
        self.assertEqual(len(sess["artifacts"]), 3)
        kinds = {a["kind"] for a in sess["artifacts"]}
        self.assertEqual(kinds, {"issue", "pr", "comment"})

        # 5. Failed gh command preserves exit code and records nothing new
        res_fail = self._run(
            ["gh", "issue", "create", "--title", "Nope", "--body", "Nope"],
            agent=True,
            extra={"FAKE_GH_FAIL": "1"},
            check=False,
        )
        self.assertEqual(res_fail.returncode, 42)

        # 6. Read-only gh command passes through cleanly
        res_list = self._run(["gh", "pr", "list"], agent=True)
        self.assertIn("#99", res_list.stdout)

    def test_multi_machine_dsse_sync_and_remote_lookup(self) -> None:
        # Generate an ephemeral SSH keypair for signing
        key_path = self.root / "id_ed25519"
        subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path), "-q"],
            check=True,
        )
        pubkey = read_pubkey_line(key_path)
        principal = f"ssh:{ssh_pubkey_fingerprint(pubkey)}"

        # Start local reference public ledger server on ephemeral port
        srv_db = self.root / "public_server.db"
        httpd, store = make_server("127.0.0.1", 0, srv_db)
        port = httpd.server_address[1]
        remote_url = f"http://127.0.0.1:{port}"
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()

        try:
            # Machine A: commit code + attest a tool-agnostic Linear comment
            (self.repo_dir / "code.py").write_text("print('hello from steve')\n", encoding="utf-8")
            self._run(["git", "add", "code.py"], agent=True)
            self._run(["git", "commit", "-m", "steve writes code"], agent=True)
            commit_sha = self._run(["git", "rev-parse", "HEAD"], agent=False).stdout.strip()

            self._run(
                ["agent-ledger", "attest", "linear:comment:lin-999", "--kind", "linear.comment", "--title", "Triaged"],
                agent=True,
            )

            # Machine A signs DSSE envelopes & syncs to public ledger
            sync_res = self._run(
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
            stats = json.loads(sync_res.stdout)
            self.assertEqual(stats, {"synced": 2, "failed": 0})

            # Machine B (completely empty local DB!) resolves both the Linear comment and git blame via public ledger
            machine_b_db = self.root / "machine_b.db"
            who_lin = json.loads(
                self._run(
                    ["agent-ledger", "who", "linear:comment:lin-999", "--remote", remote_url, "--json"],
                    agent=False,
                    extra={"AGENT_LEDGER_DB": str(machine_b_db)},
                ).stdout
            )
            self.assertEqual(len(who_lin), 1)
            self.assertEqual(who_lin[0]["agent_name"], "steve")
            self.assertEqual(who_lin[0]["kind"], "linear.comment")
            self.assertTrue(who_lin[0]["verified"])

            blame_b = json.loads(
                self._run(
                    ["agent-ledger", "blame", "code.py", "--remote", remote_url, "--json"],
                    agent=False,
                    extra={"AGENT_LEDGER_DB": str(machine_b_db)},
                ).stdout
            )
            self.assertEqual(len(blame_b), 1)
            self.assertEqual(blame_b[0]["sha"], commit_sha)
            self.assertEqual(blame_b[0]["agent"]["agent_name"], "steve")
            self.assertTrue(blame_b[0]["agent"]["verified"])
        finally:
            httpd.shutdown()
            httpd.server_close()
            store.close()


if __name__ == "__main__":
    unittest.main()
