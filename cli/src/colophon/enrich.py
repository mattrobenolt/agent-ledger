"""Client-side enrichment: reconstruct local signer, git, and pi session context from GUIDs."""

from __future__ import annotations

import contextlib
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

from .seal import unseal_json
from .signing import ssh_pubkey_fingerprint, verify_dsse
from .spec import decode_statement, entry_id, git_commit_uri, subject_hash
from .sync import default_remote_url, fetch_github_pubkeys
from .util import find_real_binary, git_output, git_repo_identity, parse_github_url

_REPO_REF_RE = re.compile(r"^(?P<repo>[^:/\s]+/[^#\s]+)#(?P<num>\d+)$")


def find_pi_session_file(session_id: str) -> str | None:
    """Locate a local pi session JSONL file matching `session_id`, if present on this machine."""
    if not session_id or len(session_id) < 6:
        return None
    sessions_root = Path(os.environ.get("PI_SESSIONS_DIR", "~/.pi/agent/sessions")).expanduser()
    if not sessions_root.is_dir():
        return None
    for match in sessions_root.glob(f"*/*_{session_id}*.jsonl"):
        if match.is_file():
            return str(match)
    return None


def enrich_pi_session(session_id: str) -> dict[str, Any] | None:
    """Read local pi session metadata (path, cwd, model, parentSession) from its JSONL log."""
    path_str = find_pi_session_file(session_id)
    if not path_str:
        return None
    info: dict[str, Any] = {"file": path_str}
    with (
        contextlib.suppress(OSError),
        Path(path_str).open(encoding="utf-8", errors="replace") as fh,
    ):
        for idx, line in enumerate(fh):
            if idx > 200:
                break
            with contextlib.suppress(json.JSONDecodeError):
                obj = json.loads(line)
                t = obj.get("type")
                if t == "session":
                    if obj.get("cwd"):
                        info["cwd"] = obj["cwd"]
                    if obj.get("timestamp"):
                        info["started_at"] = obj["timestamp"]
                    if obj.get("parentSession"):
                        info["parent_session"] = obj["parentSession"]
                elif t == "model_change" and obj.get("modelId"):
                    provider = obj.get("provider") or ""
                    model = obj["modelId"]
                    info["model"] = f"{provider}/{model}" if provider else model
    return info


def enrich_signer_from_allowed_signers(pubkey_line: str) -> str | None:
    """Look up a signing pubkey in git's configured allowed_signers file."""
    parts = pubkey_line.strip().split()
    if len(parts) < 2:
        return None
    target_key = f"{parts[0]} {parts[1]}"

    real_git = find_real_binary("git", exclude_dir=os.environ.get("COLOPHON_SHIM_DIR"))
    cfg_path = (
        git_output(real_git, ["config", "--get", "gpg.ssh.allowedsignersfile"])
        if real_git
        else None
    )
    candidates = [cfg_path] if cfg_path else ["~/.ssh/allowed_signers"]

    for raw_path in candidates:
        p = Path(raw_path).expanduser()
        if not p.is_file():
            continue
        with contextlib.suppress(OSError):
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                cols = stripped.split()
                if len(cols) >= 3 and f"{cols[1]} {cols[2]}" == target_key:
                    return cols[0]
    return None


def enrich_github_ref(target: str) -> dict[str, Any] | None:
    """Enrich a GitHub PR/issue URL or `owner/repo#num` using the caller's local `gh` CLI."""
    real_gh = find_real_binary("gh", exclude_dir=os.environ.get("COLOPHON_SHIM_DIR"))
    if not real_gh:
        return None

    parsed = parse_github_url(target)
    if parsed:
        repo = parsed["repo"]
        number = parsed["number"]
        kinds = ["pr"] if parsed["kind"] == "pr" else ["issue"]
    elif m := _REPO_REF_RE.match(target.strip()):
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


def enrich_git_commit(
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


def reverse_match_git_commit(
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
                return enrich_git_commit(real_git, sha, cwd=top)
    return None


def _signer_key_and_fp(envelope: dict[str, Any]) -> tuple[str | None, str]:
    for sig in envelope.get("signatures") or []:
        keyid = sig.get("keyid") if isinstance(sig, dict) else None
        if isinstance(keyid, str) and keyid.strip():
            try:
                return keyid, ssh_pubkey_fingerprint(keyid)
            except ValueError:
                return keyid, keyid
    return None, "unknown"


def normalize_entry(
    entry: dict[str, Any],
    *,
    source: str,
    git_info: dict[str, str] | None = None,
    github_info: dict[str, Any] | None = None,
    include_envelope: bool = False,
    deep_enrich: bool = False,
    public_only: bool = False,
) -> dict[str, Any]:
    """Uniform record shape for both local cache hits and remote ledger hits."""
    env = entry.get("envelope", entry)
    stmt = decode_statement(env)
    pred = stmt.get("predicate", {})
    subjects = stmt.get("subject") or []
    all_hashes = {
        str((s.get("digest") or {}).get("sha256", "")).lower()
        for s in subjects
        if isinstance(s, dict)
    }
    primary_hash = (subjects[0].get("digest") or {}).get("sha256") if subjects else None
    session_id = str(pred.get("session") or (pred.get("actor") or {}).get("session") or "")
    pubkey_line, signer_fp = _signer_key_and_fp(env)

    local: dict[str, Any] = {}
    sealed_raw = pred.get("sealed")
    is_sealed = isinstance(sealed_raw, str) and bool(sealed_raw)
    agent_type: str | None = (
        str(pred["ext"]["agent"])
        if isinstance(pred.get("ext"), dict) and pred["ext"].get("agent")
        else None
    )
    if is_sealed and not public_only:
        unsealed = unseal_json(sealed_raw)
        # Reject transplanted ciphertext whose bound subject digest does not match this statement.
        if unsealed and unsealed.get("subject") in (None, primary_hash):
            local["unsealed"] = unsealed
            if not session_id and unsealed.get("session"):
                session_id = str(unsealed["session"])
            if unsealed.get("agent"):
                agent_type = str(unsealed["agent"])

    if pubkey_line and not public_only:
        identity = enrich_signer_from_allowed_signers(pubkey_line)
        if identity:
            local["signer_identity"] = identity

    should_probe_pi = (not public_only) and bool(session_id) and agent_type in (None, "pi")
    pi_meta = enrich_pi_session(session_id) if (deep_enrich and should_probe_pi) else None
    if pi_meta:
        local["pi"] = pi_meta
        local["pi_session_file"] = pi_meta["file"]
    elif should_probe_pi:
        pi_log = find_pi_session_file(session_id)
        if pi_log:
            local["pi_session_file"] = pi_log

    if git_info is None and deep_enrich and not public_only:
        search_dirs = [str(Path.cwd())]
        if pi_meta and pi_meta.get("cwd"):
            search_dirs.insert(0, str(pi_meta["cwd"]))
        git_info = reverse_match_git_commit(all_hashes, search_dirs=search_dirs)

    if git_info:
        local["git"] = git_info
    if github_info:
        gh_enriched = dict(github_info)
        author = gh_enriched.get("author")
        if author and pubkey_line and default_remote_url() is not None:
            gh_enriched["author_key_verified"] = pubkey_line in fetch_github_pubkeys(str(author))
        local["github"] = gh_enriched

    out: dict[str, Any] = {
        "id": entry.get("id") or entry_id(env),
        "source": source,
        "verified": verify_dsse(env),
        "signer": signer_fp,
        "session": session_id or None,
        "sealed": is_sealed,
        "subject": primary_hash,
        "ts": pred.get("ts"),
        "local": local,
    }
    if pred.get("relations"):
        out["relations"] = pred["relations"]
    if pred.get("ext"):
        out["ext"] = pred["ext"]
    if include_envelope:
        out["envelope"] = env
    return out
