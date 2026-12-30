"""End-to-end tests for colo shims, opaque DSSE cache/outbox, and CLI."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import pytest
from click.testing import CliRunner
from pydantic import ValidationError

from colophon.cli import main
from colophon.core.enrich import normalize_entry
from colophon.core.models import InTotoDigest
from colophon.core.seal import seal_json
from colophon.core.server import make_server
from colophon.core.signing import (
    check_key_policy,
    read_pubkey_line,
    sign_statement,
    ssh_pubkey_fingerprint,
)
from colophon.core.spec import build_statement, subject_hash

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
elif args[:2] == ["issue", "list"]:
    state_val = os.environ.get("FAKE_ISSUE_STATE", "OPEN")
    print(json.dumps([{{
        "number": 42,
        "id": "I_kwDO_test42",
        "url": "https://github.com/acme/widgets/issues/42",
        "title": "Fix flaky test",
        "state": state_val,
        "author": {{"login": "mattrobenolt"}},
    }}]))
elif args[:2] == ["pr", "list"]:
    if "--json" in args:
        print(json.dumps([{{
            "number": 99,
            "id": "PR_kwDO_test99",
            "url": "https://github.com/acme/widgets/pull/99",
            "title": "Add feature",
            "state": "OPEN",
            "author": {{"login": "mattrobenolt"}},
        }}]))
    else:
        print("#99\\tFix widget")
elif args[:2] == ["pr", "merge"]:
    print("Squashed and merged pull request #99")
elif args[:2] == ["stack", "submit"]:
    print("Created PR https://github.com/acme/widgets/pull/101")
    print("Created PR https://github.com/acme/widgets/pull/102")
elif args[:2] == ["stack", "merge"]:
    print("Merged https://github.com/acme/widgets/pull/101")
    print("Merged https://github.com/acme/widgets/pull/102")
elif args[:2] == ["pr", "review"]:
    pass
elif args[:2] == ["pr", "view"]:
    ref = args[2] if len(args) > 2 else ""
    if "101" in ref:
        print(json.dumps({{
            "number": 101,
            "id": "PR_kwDO_stack101",
            "url": "https://github.com/acme/widgets/pull/101",
            "title": "Stack part 1",
            "state": "MERGED",
            "author": {{"login": "mattrobenolt"}},
            "mergeCommit": {{"oid": "1111111111111111111111111111111111111111"}},
        }}))
    elif "102" in ref:
        print(json.dumps({{
            "number": 102,
            "id": "PR_kwDO_stack102",
            "url": "https://github.com/acme/widgets/pull/102",
            "title": "Stack part 2",
            "state": "MERGED",
            "author": {{"login": "mattrobenolt"}},
            "mergeCommit": {{"oid": "2222222222222222222222222222222222222222"}},
        }}))
    else:
        print(json.dumps({{
            "number": 99,
            "id": "PR_kwDO_test99",
            "url": "https://github.com/acme/widgets/pull/99",
            "title": "Add feature",
            "state": "MERGED",
            "author": {{"login": "mattrobenolt"}},
            "mergeCommit": {{"oid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},
            "reviews": [{{"id": "PRR_kwDO_rev1"}}],
        }}))
elif args[:2] == ["issue", "view"]:
    print(json.dumps({{
        "number": 42,
        "id": "I_kwDO_test42",
        "url": "https://github.com/acme/widgets/issues/42",
        "title": "Fix flaky test",
        "state": "OPEN",
        "author": {{"login": "mattrobenolt"}},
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
    key_path: Path
    signer_fp: str

    def env(self, *, agent: bool = True, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = dict(os.environ)
        for key in list(env):
            if key.startswith(("PI_", "AGENT_", "CLAUDE_")) or key in (
                "AI_AGENT",
                "COLOPHON_AGENT",
                "COLOPHON_SESSION_ID",
                "COLOPHON_NAME",
            ):
                del env[key]
        venv_bin = str(Path(sys.executable).parent)
        env["PATH"] = f"{self.shim_dir}:{venv_bin}:{self.fake_bin}:{env.get('PATH', '')}"
        env["XDG_CONFIG_HOME"] = str(self.root / "xdg_config")
        env["COLOPHON_DB"] = str(self.db_path)
        env["COLOPHON_REMOTE"] = "off"
        env["COLOPHON_SIGNING_KEY"] = str(self.key_path)
        env["COLOPHON_DEBUG"] = "1"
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

    key_path = tmp_path / "id_ed25519"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path), "-q"],
        check=True,
    )
    signer_fp = ssh_pubkey_fingerprint(read_pubkey_line(key_path))

    res = subprocess.run(
        [sys.executable, "-m", "colophon.cli", "install", "--bin-dir", str(shim_dir)],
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
        key_path=key_path,
        signer_fp=signer_fp,
    )
    h.run(["git", "init", "-b", "main"], agent=False)
    h.run(["git", "config", "user.name", "Matt"], agent=False)
    h.run(["git", "config", "user.email", "matt@example.com"], agent=False)
    h.run(["git", "config", "commit.gpgsign", "false"], agent=False)
    h.run(["git", "remote", "add", "origin", "git@github.com:acme/widgets.git"], agent=False)
    return h


def test_installed_shims_are_static_and_store_path_free(tmp_path: Path) -> None:
    """Installed git/gh shims delegate to `colo _shim` with zero baked store paths."""
    shims_dir = tmp_path / "shims"
    shims_dir.mkdir()
    legacy = shims_dir / "colo"
    legacy.write_text('#!/bin/sh\nexec python3 -m colophon.cli "$@"\n', encoding="utf-8")

    res = subprocess.run(
        [sys.executable, "-m", "colophon.cli", "install", "--bin-dir", str(shims_dir)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "installed" in res.stdout
    assert not legacy.exists()
    for name in ("git", "gh"):
        content = (shims_dir / name).read_text(encoding="utf-8")
        assert "/nix/store/" not in content
        assert "PYTHONPATH" not in content
        assert f'exec "$COLO_BIN" _shim {name} "$@"' in content


def test_human_commit_is_not_recorded(harness: Harness) -> None:
    (harness.repo_dir / "README.md").write_text("human line\n", encoding="utf-8")
    harness.run(["git", "add", "README.md"], agent=False)
    harness.run(["git", "commit", "-m", "human init"], agent=False)

    res = harness.run(["colo", "who", "HEAD", "--json"], agent=False, check=False)
    assert res.returncode == 1
    assert json.loads(res.stdout) == []


def test_agent_commit_amend_blame_and_local_enrichment(harness: Harness) -> None:
    (harness.repo_dir / "app.txt").write_text("line 1 from human\n", encoding="utf-8")
    harness.run(["git", "add", "app.txt"], agent=False)
    harness.run(["git", "commit", "-m", "human base"], agent=False)

    # Local pi session file resolved client-side from opaque session GUID alone.
    pi_dir = harness.root / "pi_sessions" / "--demo--"
    pi_dir.mkdir(parents=True)
    pi_log = pi_dir / f"2026-12-29T00-00-00Z_{SESSION_ID}.jsonl"
    pi_log.write_text("{}\n", encoding="utf-8")

    (harness.repo_dir / "app.txt").write_text(
        "line 1 from human\nline 2 from steve\n", encoding="utf-8"
    )
    harness.run(["git", "-C", str(harness.repo_dir), "add", "app.txt"], cwd=harness.root)
    harness.run(
        ["git", "-C", str(harness.repo_dir), "commit", "-m", "agent adds line 2"],
        cwd=harness.root,
    )

    sha1 = harness.run(["git", "rev-parse", "HEAD"], agent=False).stdout.strip()
    who1 = json.loads(
        harness.run(
            ["colo", "who", sha1, "--include-envelope", "--json"],
            extra={"PI_SESSIONS_DIR": str(harness.root / "pi_sessions")},
        ).stdout
    )
    assert len(who1) == 1
    assert who1[0]["verified"] is True
    assert who1[0]["signer"] == harness.signer_fp
    assert who1[0]["session"] == SESSION_ID
    assert who1[0]["local"]["git"]["repo"] == "acme/widgets"
    assert who1[0]["local"]["git"]["subject"] == "agent adds line 2"
    assert who1[0]["local"]["pi_session_file"] == str(pi_log)

    # Confirm the signed DSSE payload leaks zero human/repo/agent names.
    env_dump = json.dumps(who1[0]["envelope"])
    for forbidden in ("acme/widgets", "steve", "mattrobenolt", "gemini-4-neon"):
        assert forbidden not in env_dump

    harness.run(["git", "commit", "--amend", "-m", "agent adds line 2 (amended)"])
    sha2 = harness.run(["git", "rev-parse", "HEAD"], agent=False).stdout.strip()
    assert sha1 != sha2

    who2 = json.loads(harness.run(["colo", "who", sha2, "--json"]).stdout)
    assert len(who2) >= 1
    assert who2[0]["session"] == SESSION_ID

    blame = json.loads(harness.run(["colo", "git", "blame", "app.txt", "--json"]).stdout)
    assert len(blame) == 2
    assert blame[0]["agent"] is None
    assert blame[1]["agent"]["session"] == SESSION_ID

    log_out = json.loads(harness.run(["colo", "git", "log", "-n", "5", "--json"]).stdout)
    assert len(log_out) == 2
    assert log_out[0]["agent"]["session"] == SESSION_ID
    assert log_out[1]["agent"] is None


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

    harness.run(["git", "checkout", "feat"], agent=False)
    harness.run(["git", "rebase", "main"], agent=False)
    rebased_sha = harness.run(["git", "rev-parse", "HEAD"], agent=False).stdout.strip()
    assert orig_sha != rebased_sha

    who = json.loads(harness.run(["colo", "who", rebased_sha, "--json"]).stdout)
    assert len(who) == 1
    assert who[0]["session"] == SESSION_ID
    assert who[0]["verified"] is True


def test_gh_issue_pr_comment_injection_and_lookup(harness: Harness) -> None:
    res = harness.run(
        ["gh", "issue", "create", "--title", "Fix flaky test", "--body", "Repro steps here"]
    )
    assert res.stdout.strip() == "https://github.com/acme/widgets/issues/42"

    by_ref = json.loads(harness.run(["colo", "who", "acme/widgets#42", "--json"]).stdout)
    assert len(by_ref) >= 1
    assert by_ref[0]["session"] == SESSION_ID
    assert by_ref[0]["verified"] is True

    by_url = json.loads(
        harness.run(["colo", "who", "https://github.com/acme/widgets/issues/42", "--json"]).stdout
    )
    assert len(by_url) >= 1

    body_file = harness.root / "pr_body.md"
    body_file.write_text("PR description", encoding="utf-8")
    res_pr = harness.run(
        ["gh", "pr", "create", "-t", "Add feature", "-F", str(body_file)],
        extra={"COLOPHON_INJECT_COMMENT": "1"},
    )
    assert res_pr.stdout.strip() == "https://github.com/acme/widgets/pull/99"
    assert body_file.read_text(encoding="utf-8") == "PR description"

    # Lookup by immutable GitHub GraphQL node ID (survives repo renames).
    by_node = json.loads(
        harness.run(["colo", "who", "github:node:PR_kwDO_test99", "--json"]).stdout
    )
    assert len(by_node) == 1
    assert by_node[0]["session"] == SESSION_ID

    res_c = harness.run(["gh", "issue", "comment", "42", "-b", "Investigating"])
    assert "#issuecomment-123456" in res_c.stdout

    # gh pr review --approve (empty stdout) falls back to gh pr view reviews[].
    harness.run(["gh", "pr", "review", "99", "--approve"])
    by_rev = json.loads(harness.run(["colo", "who", "github:node:PRR_kwDO_rev1", "--json"]).stdout)
    assert len(by_rev) == 1
    assert by_rev[0]["session"] == SESSION_ID

    sess = json.loads(harness.run(["colo", "session", "01a2bed0", "--json"]).stdout)
    assert len(sess["entries"]) >= 4

    stats_out = json.loads(harness.run(["colo", "stats", "--json"]).stdout)
    assert stats_out["entries"] >= 4

    uninst_dir = harness.root / "uninst_test"
    harness.run(["colo", "install", "--bin-dir", str(uninst_dir)], agent=False)
    assert (uninst_dir / "git").exists()
    harness.run(["colo", "uninstall", "--bin-dir", str(uninst_dir)], agent=False)
    assert not (uninst_dir / "git").exists()

    res_fail = harness.run(
        ["gh", "issue", "create", "--title", "Nope", "--body", "Nope"],
        extra={"FAKE_GH_FAIL": "1"},
        check=False,
    )
    assert res_fail.returncode == 42

    res_list = harness.run(["gh", "pr", "list"])
    assert "#99" in res_list.stdout


def test_attest_aliases_relations_and_colophon_session_env(harness: Harness) -> None:
    res = harness.run(
        [
            "colo",
            "attest",
            "github:node:PR_kwDO_test99",
            "--alias",
            "locator=github:pr:acme/widgets#99",
            "--relation",
            "squashed_from=github:pr:acme/widgets#99",
            "--no-seal",
            "--json",
        ],
        agent=False,
        extra={"COLOPHON_SESSION_ID": SESSION_ID, "COLOPHON_AGENT": "pi"},
    )
    out = json.loads(res.stdout)
    assert out["session"] == SESSION_ID

    by_url = json.loads(
        harness.run(
            ["colo", "who", "https://github.com/acme/widgets/pull/99", "--json"],
            agent=False,
        ).stdout
    )
    assert len(by_url) == 1
    assert by_url[0]["verified"] is True
    assert by_url[0]["session"] == SESSION_ID
    assert by_url[0]["relations"] == [
        {"type": "squashed_from", "digest": subject_hash("github:pr:acme/widgets#99")}
    ]

    by_locator = json.loads(
        harness.run(
            ["colo", "who", "github:pr:acme/widgets#99", "--json"],
            agent=False,
        ).stdout
    )
    assert len(by_locator) == 1
    assert by_locator[0]["session"] == SESSION_ID


def test_multi_machine_dsse_sync_and_remote_lookup(harness: Harness) -> None:
    httpd, store = make_server("127.0.0.1", 0, harness.root / "public_server.db")
    remote_url = f"http://127.0.0.1:{httpd.server_address[1]}"
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    try:
        # Unsealed mode enables remote cross-machine session indexing.
        (harness.repo_dir / "code.py").write_text("print('hello from steve')\n", encoding="utf-8")
        harness.run(["git", "add", "code.py"], agent=True)
        harness.run(
            ["git", "commit", "-m", "steve writes code"],
            agent=True,
            extra={"COLOPHON_SEAL": "0"},
        )
        commit_sha = harness.run(["git", "rev-parse", "HEAD"], agent=False).stdout.strip()

        harness.run(
            ["colo", "attest", "linear:comment:lin-999", "--no-seal"],
            agent=True,
        )

        sync_res = harness.run(
            ["colo", "sync", "--remote", remote_url, "--json"],
            agent=False,
        )
        assert json.loads(sync_res.stdout) == {"synced": 2, "failed": 0}

        machine_b_db = harness.root / "machine_b.db"
        who_lin = json.loads(
            harness.run(
                ["colo", "who", "linear:comment:lin-999", "--remote", remote_url, "--json"],
                agent=False,
                extra={"COLOPHON_DB": str(machine_b_db)},
            ).stdout
        )
        assert len(who_lin) == 1
        assert who_lin[0]["source"] == "remote"
        assert who_lin[0]["session"] == SESSION_ID
        assert who_lin[0]["signer"] == harness.signer_fp
        assert who_lin[0]["verified"] is True

        # Second lookup on Machine B hits local cache with the exact same schema.
        who_cached = json.loads(
            harness.run(
                ["colo", "who", "linear:comment:lin-999", "--remote", remote_url, "--json"],
                agent=False,
                extra={"COLOPHON_DB": str(machine_b_db)},
            ).stdout
        )
        assert who_cached[0]["source"] == "cache"
        assert who_cached[0]["id"] == who_lin[0]["id"]

        blame_b = json.loads(
            harness.run(
                ["colo", "git", "blame", "code.py", "--remote", remote_url, "--json"],
                agent=False,
                extra={"COLOPHON_DB": str(machine_b_db)},
            ).stdout
        )
        assert len(blame_b) == 1
        assert blame_b[0]["sha"] == commit_sha
        assert blame_b[0]["agent"]["session"] == SESSION_ID
        assert blame_b[0]["agent"]["verified"] is True

        remote_sess = json.loads(
            harness.run(
                ["colo", "session", "01a2bed0", "--remote", remote_url, "--json"],
                agent=False,
                extra={"COLOPHON_DB": str(machine_b_db)},
            ).stdout
        )
        assert len(remote_sess["entries"]) == 2

        # Verify using a 12-char short entry ID prefix against the remote API.
        verify_out = json.loads(
            harness.run(
                ["colo", "verify", who_lin[0]["id"][:12], "--remote", remote_url, "--json"],
                agent=False,
                extra={"COLOPHON_DB": str(machine_b_db)},
            ).stdout
        )
        assert verify_out["ok"] is True
        assert verify_out["sig_ok"] is True
        assert verify_out["signer"] == harness.signer_fp
    finally:
        httpd.shutdown()
        httpd.server_close()
        store.close()


def test_gh_pr_squash_merge_bridges_commit_to_pr(harness: Harness) -> None:
    httpd, store = make_server("127.0.0.1", 0, harness.root / "merge_server.db")
    remote_url = f"http://127.0.0.1:{httpd.server_address[1]}"
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    try:
        harness.run(["gh", "pr", "create", "-t", "Add feature", "-b", "Desc"], agent=True)
        harness.run(["gh", "pr", "merge", "99", "--squash"], agent=True)
        harness.run(["colo", "sync", "--remote", remote_url], agent=False)

        squash_sha = "a" * 40
        machine_b_db = harness.root / "machine_b_merge.db"
        who = json.loads(
            harness.run(
                ["colo", "who", squash_sha, "--remote", remote_url, "--json"],
                agent=False,
                extra={"COLOPHON_DB": str(machine_b_db)},
            ).stdout
        )
        assert len(who) >= 1
        assert who[0]["session"] == SESSION_ID
        assert who[0]["verified"] is True
        # Client-side same-signer traversal follows squashed_from back to the PR entry
        assert len(who[0].get("related", [])) == 1
        assert who[0]["related"][0]["relation"] == "squashed_from"
        assert who[0]["related"][0]["session"] == SESSION_ID
    finally:
        httpd.shutdown()
        httpd.server_close()
        store.close()


def test_background_auto_sync_and_parallel_agents(harness: Harness) -> None:
    httpd, store = make_server("127.0.0.1", 0, harness.root / "parallel_server.db")
    remote_url = f"http://127.0.0.1:{httpd.server_address[1]}"
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    try:

        def _worker(idx: int) -> None:
            harness.run(
                ["colo", "attest", f"linear:comment:parallel-{idx}"],
                agent=True,
                extra={
                    "PI_SESSION_ID": f"sess-parallel-{idx:02d}",
                    "COLOPHON_REMOTE": remote_url,
                },
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(_worker, range(8)))

        machine_b_db = harness.root / "machine_b_parallel.db"
        deadline = time.monotonic() + 5.0
        found = 0
        while time.monotonic() < deadline:
            found = 0
            for idx in range(8):
                res = harness.run(
                    [
                        "colo",
                        "who",
                        f"linear:comment:parallel-{idx}",
                        "--remote",
                        remote_url,
                        "--json",
                    ],
                    agent=False,
                    extra={"COLOPHON_DB": str(machine_b_db)},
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


def test_age_sealed_attestation_confidentiality(harness: Harness) -> None:
    # Second keypair representing a stranger without decryption access.
    stranger_key = harness.root / "stranger_ed25519"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(stranger_key), "-q"],
        check=True,
    )

    httpd, store = make_server("127.0.0.1", 0, harness.root / "sealed_server.db")
    remote_url = f"http://127.0.0.1:{httpd.server_address[1]}"
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    try:
        # Sealed by default (no --seal flag needed); captures orthogonal REX_BLOCK metadata too.
        harness.run(
            ["colo", "attest", "linear:issue:SEC-1"],
            agent=True,
            extra={"REX_BLOCK": "block:01a2becf-test-rex-pane"},
        )
        harness.run(["colo", "sync", "--remote", remote_url], agent=False)

        # Stranger queries remote: signature verifies, but session/agent/model are sealed!
        stranger_db = harness.root / "stranger.db"
        stranger_who = json.loads(
            harness.run(
                [
                    "colo",
                    "who",
                    "linear:issue:SEC-1",
                    "--remote",
                    remote_url,
                    "--include-envelope",
                    "--json",
                ],
                agent=False,
                extra={
                    "COLOPHON_DB": str(stranger_db),
                    "COLOPHON_SIGNING_KEY": str(stranger_key),
                },
            ).stdout
        )
        assert len(stranger_who) == 1
        assert stranger_who[0]["verified"] is True
        assert stranger_who[0]["sealed"] is True
        assert stranger_who[0]["session"] is None
        assert SESSION_ID not in json.dumps(stranger_who[0]["envelope"])

        # Owner queries remote with their SSH key: automatically unseals session + agent metadata!
        owner_db = harness.root / "owner_fresh.db"
        owner_who = json.loads(
            harness.run(
                ["colo", "who", "linear:issue:SEC-1", "--remote", remote_url, "--json"],
                agent=False,
                extra={"COLOPHON_DB": str(owner_db)},
            ).stdout
        )
        assert owner_who[0]["verified"] is True
        assert owner_who[0]["sealed"] is True
        assert owner_who[0]["session"] == SESSION_ID
        assert owner_who[0]["local"]["unsealed"]["name"] == "steve"
        assert owner_who[0]["local"]["unsealed"]["model"] == "gemini-4-neon"
        assert owner_who[0]["local"]["unsealed"]["rex_block"] == "block:01a2becf-test-rex-pane"

        # colo open --json / --dry-run resolves the harness resume command without spawning it.
        open_json = json.loads(
            harness.run(
                ["colo", "open", "linear:issue:SEC-1", "--remote", remote_url, "--json"],
                agent=False,
                extra={"COLOPHON_DB": str(owner_db)},
            ).stdout
        )
        assert open_json["agent"] == "pi"
        assert open_json["session"] == SESSION_ID
        assert open_json["rex_block"] == "block:01a2becf-test-rex-pane"
        assert open_json["command"] == ["pi", "--session", SESSION_ID]

        open_dry = harness.run(
            ["colo", "open", "linear:issue:SEC-1", "--remote", remote_url, "--dry-run"],
            agent=False,
            extra={"COLOPHON_DB": str(owner_db)},
        ).stdout.strip()
        assert open_dry.endswith(f"pi --session {SESSION_ID}")

        # --public simulates an external viewer even on the owner's own machine.
        public_who = json.loads(
            harness.run(
                ["colo", "who", "linear:issue:SEC-1", "--remote", remote_url, "--public", "--json"],
                agent=False,
            ).stdout
        )
        assert public_who[0]["source"] == "remote"
        assert public_who[0]["verified"] is True
        assert public_who[0]["sealed"] is True
        assert public_who[0]["session"] is None
        assert "unsealed" not in public_who[0]["local"]
        assert "pi_session_file" not in public_who[0]["local"]
    finally:
        httpd.shutdown()
        httpd.server_close()
        store.close()


def test_council_security_invariants(harness: Harness) -> None:
    httpd, store = make_server("127.0.0.1", 0, harness.root / "sec_server.db")
    remote_url = f"http://127.0.0.1:{httpd.server_address[1]}"
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    try:
        # 1. Empty {}, {signer}, wildcard, and short session queries must return 400.
        for bad_body in (
            {},
            {"signer": harness.signer_fp},
            {"hashes": []},
            {"session": "%"},
            {"session": "short"},
            {"session": "01a2bed0_%"},
        ):
            req = urllib.request.Request(
                f"{remote_url}/api/v1/index/retrieve",
                data=json.dumps(bad_body).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with pytest.raises(urllib.error.HTTPError) as exc_info:
                urllib.request.urlopen(req, timeout=5)
            assert exc_info.value.code == 400

        # 2. Public /api/v1/log/recent must return 404.
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"{remote_url}/api/v1/log/recent", timeout=5)
        assert exc_info.value.code == 404

        # 3. age ciphertext transplanted onto a different subject must be rejected on unseal.
        pubkey = read_pubkey_line(harness.key_path)
        sealed_for_a = seal_json(
            {"subject": subject_hash("linear:issue:A"), "session": SESSION_ID},
            recipients=[pubkey],
        )
        transplanted_stmt = build_statement(
            subject_uri="linear:issue:B",
            ts="2026-12-29T03:00:00Z",
            sealed=sealed_for_a,
        )
        transplanted_env = sign_statement(transplanted_stmt, signing_key=harness.key_path)
        rec = normalize_entry({"envelope": transplanted_env}, source="remote")
        assert rec["sealed"] is True
        assert rec["session"] is None
        assert "unsealed" not in rec["local"]
    finally:
        httpd.shutdown()
        httpd.server_close()
        store.close()


def test_pydantic_models_and_schema_command() -> None:
    runner = CliRunner()
    for name in ("envelope", "statement", "predicate", "sealed", "entry"):
        res = runner.invoke(main, ["schema", name])
        assert res.exit_code == 0
        doc = json.loads(res.output)
        assert "properties" in doc

    with pytest.raises(ValidationError):
        InTotoDigest(sha256="not-a-64-hex-digest")


def test_multi_recipient_age_sealing_and_keygen(harness: Harness) -> None:
    seal_key_path = harness.root / "seal.key"
    kg = json.loads(
        harness.run(["colo", "keygen", "-o", str(seal_key_path), "--json"], agent=False).stdout
    )
    age_pub = kg["public_key"]
    assert age_pub.startswith("age1")
    assert seal_key_path.is_file()

    # Seal to BOTH the native age X25519 key AND the SSH signing key.
    ssh_pub = read_pubkey_line(harness.key_path)
    harness.run(
        ["colo", "attest", "linear:issue:MULTI-1"],
        agent=True,
        extra={"COLOPHON_RECIPIENTS": f"{age_pub},{ssh_pub}"},
    )

    # Decrypts with the native age X25519 key (e.g. Mac with 1Password SSH signing)
    who_age = json.loads(
        harness.run(
            ["colo", "who", "linear:issue:MULTI-1", "--json"],
            agent=False,
            extra={
                "COLOPHON_IDENTITY": str(seal_key_path),
                "COLOPHON_SIGNING_KEY": ssh_pub,  # literal pubkey only, no private SSH key on disk
            },
        ).stdout
    )
    assert who_age[0]["session"] == SESSION_ID

    # AND decrypts with the on-disk SSH private key (e.g. Linux launchpad)
    who_ssh = json.loads(
        harness.run(
            ["colo", "who", "linear:issue:MULTI-1", "--json"],
            agent=False,
        ).stdout
    )
    assert who_ssh[0]["session"] == SESSION_ID

    # colo keys add / list / remove manages ~/.config/colophon/recipients cleanly.
    xdg_cfg = harness.root / "xdg_config"
    harness.run(
        ["colo", "keys", "add", age_pub],
        agent=False,
        extra={"XDG_CONFIG_HOME": str(xdg_cfg)},
    )
    listed = json.loads(
        harness.run(
            ["colo", "keys", "list", "--json"],
            agent=False,
            extra={"XDG_CONFIG_HOME": str(xdg_cfg)},
        ).stdout
    )
    assert age_pub in listed["active_recipients"]
    harness.run(
        ["colo", "keys", "remove", age_pub[:16]],
        agent=False,
        extra={"XDG_CONFIG_HOME": str(xdg_cfg)},
    )
    listed2 = json.loads(
        harness.run(
            ["colo", "keys", "list", "--json"],
            agent=False,
            extra={"XDG_CONFIG_HOME": str(xdg_cfg)},
        ).stdout
    )
    assert age_pub not in listed2["active_recipients"]

    # colo config set/get/list/unset persists to config.toml and drives public_meta.
    harness.run(
        ["colo", "config", "set", "public_meta", "true"],
        agent=False,
        extra={"XDG_CONFIG_HOME": str(xdg_cfg)},
    )
    cfg_val = harness.run(
        ["colo", "config", "get", "public_meta"],
        agent=False,
        extra={"XDG_CONFIG_HOME": str(xdg_cfg)},
    ).stdout.strip()
    assert cfg_val == "true"
    harness.run(
        ["colo", "attest", "linear:issue:CFG-1"],
        agent=True,
        extra={"XDG_CONFIG_HOME": str(xdg_cfg)},
    )
    who_cfg = json.loads(
        harness.run(
            ["colo", "who", "linear:issue:CFG-1", "--json"],
            agent=False,
            extra={"XDG_CONFIG_HOME": str(xdg_cfg)},
        ).stdout
    )
    assert who_cfg[0]["ext"] == {"agent": "pi", "model": "gemini-4-neon"}


def test_key_policy_linear_module_and_gh_pr_list(harness: Harness, tmp_path: Path) -> None:
    # 1. CNSA 2.0 key policy check enforces RSA >= 3072 and rejects P-256.
    for key_type, bits, expected_ok in [
        ("ed25519", None, True),
        ("ecdsa", 384, True),
        ("ecdsa", 256, False),
        ("rsa", 2048, False),
        ("rsa", 3072, True),
    ]:
        kp = tmp_path / f"policy_{key_type}_{bits}"
        cmd = ["ssh-keygen", "-t", key_type, "-N", "", "-f", str(kp), "-q"]
        if bits:
            cmd.extend(["-b", str(bits)])
        subprocess.run(cmd, check=True)
        pub = read_pubkey_line(kp)
        ok, _ = check_key_policy(pub)
        assert ok is expected_ok, f"{key_type}-{bits} expected {expected_ok}"

    # 2. Linear URL resolves to the same blind digest as linear:issue:<KEY>.
    harness.run(["colo", "attest", "linear:issue:ENG-77"], agent=True)
    who_lin_url = json.loads(
        harness.run(
            ["colo", "who", "https://linear.app/acme/issue/ENG-77/fix-flaky-ci", "--json"],
            agent=False,
        ).stdout
    )
    assert len(who_lin_url) == 1
    assert who_lin_url[0]["session"] == SESSION_ID

    # 3. colo gh pr list annotates PRs with verified provenance.
    harness.run(["gh", "pr", "create", "-t", "Add feature", "-b", "Body"], agent=True)
    gh_list = json.loads(harness.run(["colo", "gh", "pr", "list", "--json"], agent=False).stdout)
    assert len(gh_list) == 1
    assert gh_list[0]["number"] == 99
    assert gh_list[0]["provenance"]["session"] == SESSION_ID


def test_watch_tree_cache_and_git_conflict_rebase_cherry_pick(
    harness: Harness, tmp_path: Path
) -> None:
    # 1. Watch detects OPEN -> CLOSED transition on an agent-authored issue and runs --on-event.
    harness.run(["gh", "issue", "create", "-t", "Flaky", "-b", "Details"], agent=True)
    watch_state = tmp_path / "watch_state.json"
    hook_out = tmp_path / "hook_fired.txt"

    first = json.loads(
        harness.run(
            ["colo", "watch", "--once", "--state-file", str(watch_state), "--json"],
            agent=False,
            extra={"FAKE_ISSUE_STATE": "OPEN"},
        ).stdout
    )
    assert first == []

    second = json.loads(
        harness.run(
            [
                "colo",
                "watch",
                "--once",
                "--state-file",
                str(watch_state),
                "--on-event",
                f'printf "%s:%s" "$COLOPHON_EVENT" "$COLOPHON_SESSION_ID" > {hook_out}',
                "--json",
            ],
            agent=False,
            extra={"FAKE_ISSUE_STATE": "CLOSED"},
        ).stdout
    )
    assert len(second) == 1
    assert second[0]["event"] == "issue.closed"
    assert second[0]["session"] == SESSION_ID
    assert hook_out.read_text(encoding="utf-8") == f"issue.closed:{SESSION_ID}"

    # 2. colo tree and colo cache info/prune (unsynced entries are never pruned).
    tree_out = json.loads(harness.run(["colo", "tree", "--json"], agent=False).stdout)
    assert tree_out["session_id"] == SESSION_ID
    assert len(tree_out["entries"]) >= 1

    cinfo = json.loads(harness.run(["colo", "cache", "info", "--json"], agent=False).stdout)
    assert cinfo["unsynced"] >= 1
    cprune = json.loads(
        harness.run(["colo", "cache", "prune", "--older-than", "0", "--json"], agent=False).stdout
    )
    assert cprune["pruned"] == 0  # unsynced outbox items are protected

    # 3. git cherry-pick records cherry_picked_from relation & resolves via same-signer traversal.
    (harness.repo_dir / "base.txt").write_text("v1\n", encoding="utf-8")
    harness.run(["git", "add", "base.txt"], agent=False)
    harness.run(["git", "commit", "-m", "base"], agent=False)
    base_sha = harness.run(["git", "rev-parse", "HEAD"], agent=False).stdout.strip()

    harness.run(["git", "checkout", "-b", "side"], agent=False)
    (harness.repo_dir / "pick.txt").write_text("picked\n", encoding="utf-8")
    harness.run(["git", "add", "pick.txt"], agent=True)
    harness.run(["git", "commit", "-m", "side commit"], agent=True)
    side_sha = harness.run(["git", "rev-parse", "HEAD"], agent=False).stdout.strip()

    harness.run(["git", "checkout", "main"], agent=False)
    harness.run(["git", "cherry-pick", side_sha], agent=True)
    picked_sha = harness.run(["git", "rev-parse", "HEAD"], agent=False).stdout.strip()
    who_pick = json.loads(harness.run(["colo", "who", picked_sha, "--json"], agent=False).stdout)
    assert len(who_pick) >= 1
    assert any(
        r["type"] == "cherry_picked_from" for entry in who_pick for r in entry.get("relations", [])
    )

    # 3b. Fast-forward `git merge` does NOT re-attest existing commits.
    harness.run(["git", "checkout", "-b", "ff-branch"], agent=False)
    (harness.repo_dir / "human_ff.txt").write_text("human\n", encoding="utf-8")
    harness.run(["git", "add", "human_ff.txt"], agent=False)
    harness.run(["git", "commit", "-m", "human commit on branch"], agent=False)
    ff_sha = harness.run(["git", "rev-parse", "HEAD"], agent=False).stdout.strip()
    harness.run(["git", "checkout", "main"], agent=False)
    harness.run(["git", "merge", "--ff-only", "ff-branch"], agent=True)
    who_ff = harness.run(["colo", "who", ff_sha, "--json"], agent=False, check=False)
    assert who_ff.returncode == 1

    # 4. Real conflict-paused `git rebase --continue` records rebased commit.
    harness.run(["git", "checkout", "-b", "conflict-feat", base_sha], agent=False)
    (harness.repo_dir / "base.txt").write_text("agent version\n", encoding="utf-8")
    harness.run(["git", "add", "base.txt"], agent=True)
    harness.run(["git", "commit", "-m", "agent edits base"], agent=True)

    harness.run(["git", "checkout", "main"], agent=False)
    (harness.repo_dir / "base.txt").write_text("main version\n", encoding="utf-8")
    harness.run(["git", "add", "base.txt"], agent=False)
    harness.run(["git", "commit", "-m", "main edits base"], agent=False)

    harness.run(["git", "checkout", "conflict-feat"], agent=False)
    reb = harness.run(["git", "rebase", "main"], agent=True, check=False)
    assert reb.returncode != 0  # conflict paused
    (harness.repo_dir / "base.txt").write_text("resolved version\n", encoding="utf-8")
    harness.run(["git", "add", "base.txt"], agent=True)
    harness.run(
        ["git", "rebase", "--continue"],
        agent=True,
        extra={"GIT_EDITOR": "true"},
    )
    resolved_sha = harness.run(["git", "rev-parse", "HEAD"], agent=False).stdout.strip()
    who_reb = json.loads(harness.run(["colo", "who", resolved_sha, "--json"], agent=False).stdout)
    assert len(who_reb) >= 1
    assert who_reb[0]["session"] == SESSION_ID

    # 5. colo doctor rejects an RSA-2048 signing key with non-zero exit.
    rsa2048 = tmp_path / "id_rsa_2048"
    subprocess.run(
        ["ssh-keygen", "-t", "rsa", "-b", "2048", "-N", "", "-f", str(rsa2048), "-q"], check=True
    )
    doc_res = harness.run(
        ["colo", "doctor", "--json"],
        agent=False,
        extra={"COLOPHON_SIGNING_KEY": str(rsa2048)},
        check=False,
    )
    assert doc_res.returncode == 1
    assert json.loads(doc_res.stdout)["key_policy_ok"] is False


def test_gh_stack_submit_and_merge(harness: Harness) -> None:
    res = harness.run(["gh", "stack", "submit"], agent=True)
    assert "pull/101" in res.stdout
    assert "pull/102" in res.stdout

    for ref in ("acme/widgets#101", "acme/widgets#102", "github:node:PR_kwDO_stack101"):
        who = json.loads(harness.run(["colo", "who", ref, "--json"], agent=False).stdout)
        assert len(who) == 1
        assert who[0]["session"] == SESSION_ID

    harness.run(["gh", "stack", "merge"], agent=True)
    for sha in ("1" * 40, "2" * 40):
        who = json.loads(harness.run(["colo", "who", sha, "--json"], agent=False).stdout)
        assert len(who) >= 1
        assert who[0]["session"] == SESSION_ID
        assert any(r["type"] == "squashed_from" for r in who[0].get("relations", []))


def test_pi_roam_runtime_module(harness: Harness, tmp_path: Path) -> None:
    from colophon.core.context import detect_context  # noqa: PLC0415
    from colophon.modules import build_open_command  # noqa: PLC0415

    roam_sid = "01a2b5ce-75b6-7442-887a-b5d764291d33"

    # 1. detect_context recognizes COLOPHON_AGENT=pi-roam and PI_ROAM_SESSION_ID.
    ctx1 = detect_context(
        {
            "COLOPHON_SESSION_ID": roam_sid,
            "COLOPHON_AGENT": "pi-roam",
            "COLOPHON_MODEL": "anthropic/claude-opus-5-6",
        }
    )
    assert ctx1 is not None
    assert ctx1.agent == "pi-roam"
    assert ctx1.session_id == roam_sid
    assert ctx1.model == "anthropic/claude-opus-5-6"

    ctx2 = detect_context({"PI_ROAM_SESSION_ID": roam_sid})
    assert ctx2 is not None
    assert ctx2.agent == "pi-roam"
    assert ctx2.session_id == roam_sid

    # 2. open_command does NOT fall back to `pi --session` when no Pi Roam URL is configured.
    assert build_open_command("pi-roam", roam_sid) is None

    # 3. End-to-end commit via git shim with Pi Roam env + transcript + session URL.
    transcript = tmp_path / f"roam-{roam_sid}.jsonl"
    transcript.write_text(
        json.dumps({"type": "session", "cwd": str(harness.repo_dir)})
        + "\n"
        + json.dumps(
            {"type": "model_change", "provider": "anthropic", "modelId": "claude-opus-5-6"}
        )
        + "\n",
        encoding="utf-8",
    )
    (harness.repo_dir / "roam.txt").write_text("from pi roam\n", encoding="utf-8")
    harness.run(["git", "add", "roam.txt"], agent=False)
    roam_env = {
        "COLOPHON_AGENT": "pi-roam",
        "COLOPHON_SESSION_ID": roam_sid,
        "COLOPHON_MODEL": "anthropic/claude-opus-5-6",
        "PI_ROAM_TRANSCRIPT": str(transcript),
        "PI_ROAM_URL": "https://roam.example.test",
    }
    harness.run(["git", "commit", "-m", "pi roam commit"], agent=False, extra=roam_env)
    sha = harness.run(["git", "rev-parse", "HEAD"], agent=False).stdout.strip()

    who = json.loads(harness.run(["colo", "who", sha, "--json"], agent=False).stdout)
    assert len(who) == 1
    rec = who[0]
    assert rec["session"] == roam_sid
    assert rec["local"]["unsealed"]["agent"] == "pi-roam"
    assert rec["local"]["unsealed"]["model"] == "anthropic/claude-opus-5-6"
    assert rec["local"]["pi_roam_session_file"] == str(transcript)
    assert rec["local"]["pi_roam"]["cwd"] == str(harness.repo_dir)
    assert rec["local"]["pi_roam_session_url"] == f"https://roam.example.test/sessions/{roam_sid}"

    opened = json.loads(
        harness.run(["colo", "open", sha, "--dry-run", "--json"], agent=False).stdout
    )
    assert opened["agent"] == "pi-roam"
    assert opened["command"][-1] == f"https://roam.example.test/sessions/{roam_sid}"


def test_background_sync_cmd_uses_nix_wrapper_not_bare_python(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Under Nix, sys.executable cannot import colophon; background sync must invoke `colo`."""
    from colophon.core.sync import _background_sync_cmd  # noqa: PLC0415

    fake_colo = tmp_path / "colo"
    fake_colo.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_colo.chmod(0o755)

    monkeypatch.setattr(sys, "argv", [str(fake_colo), "_shim", "git", "commit"])
    assert _background_sync_cmd() == [str(fake_colo), "sync", "--quiet"]

    monkeypatch.setattr(sys, "argv", ["/nonexistent/python", "-m", "colophon.cli"])
    monkeypatch.setenv("PATH", str(tmp_path))
    assert _background_sync_cmd() == [str(fake_colo), "sync", "--quiet"]
