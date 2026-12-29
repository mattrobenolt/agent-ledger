"""Event watcher for Colophon: detects state changes on agent-authored PRs & issues."""

from __future__ import annotations

import json
import os
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from colophon.core.db import default_db_path
from colophon.core.sync import default_remote_url
from colophon.core.util import debug, find_real_binary
from colophon.modules import build_open_command
from colophon.modules.github import _batch_resolve_github_items


def default_watch_state_path() -> Path:
    return default_db_path().parent / "watch_state.json"


def _load_state(path: Path) -> dict[str, dict[str, Any]]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError, json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


def _save_state(path: Path, state: dict[str, dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _gh_list_raw(kind: str, *, repo: str | None, limit: int) -> list[dict[str, Any]]:
    real_gh = find_real_binary("gh", exclude_dir=os.environ.get("COLOPHON_SHIM_DIR"))
    if not real_gh:
        raise RuntimeError("gh not found on PATH")
    fields = (
        "number,title,state,author,url,id,reviewDecision"
        if kind == "pr"
        else "number,title,state,author,url,id"
    )
    cmd = [real_gh, kind, "list", "--state", "all", "--limit", str(limit), "--json", fields]
    if repo:
        cmd.extend(["-R", repo])
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip() or f"gh {kind} list failed")
    parsed = json.loads(res.stdout or "[]")
    return parsed if isinstance(parsed, list) else []


def _classify_transition(
    kind: str,
    prev: dict[str, Any] | None,
    cur_state: str,
    cur_review: str | None,
) -> str | None:
    if prev is None:
        return None
    old_state = str(prev.get("state") or "")
    old_review = prev.get("reviewDecision")
    if cur_state != old_state:
        if kind == "issue" and cur_state == "CLOSED":
            return "issue.closed"
        if kind == "issue" and cur_state == "OPEN":
            return "issue.reopened"
        if kind == "pr" and cur_state == "MERGED":
            return "pr.merged"
        if kind == "pr" and cur_state == "CLOSED":
            return "pr.closed"
        return f"{kind}.state_changed"
    if kind == "pr" and cur_review and cur_review != old_review:
        if cur_review == "APPROVED":
            return "pr.approved"
        if cur_review == "CHANGES_REQUESTED":
            return "pr.changes_requested"
    return None


def poll_once(
    *,
    repo: str | None = None,
    limit: int = 30,
    remote: str | None = None,
    state_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Run one watch pass, update persisted state, and return newly triggered wake-up events."""
    s_path = state_path or default_watch_state_path()
    prev_state = _load_state(s_path)
    next_state = dict(prev_state)
    remote_url = remote or default_remote_url()
    events: list[dict[str, Any]] = []

    for kind in ("pr", "issue"):
        try:
            raw_items = _gh_list_raw(kind, repo=repo, limit=limit)
        except Exception as exc:
            debug(f"watch gh {kind} list failed: {exc}")
            continue

        enriched = _batch_resolve_github_items(kind, raw_items, remote_url)
        raw_by_num = {item.get("number"): item for item in raw_items}

        for item in enriched:
            rec = item.get("provenance")
            if not isinstance(rec, dict):
                continue
            url = str(item.get("url") or "")
            if not url:
                continue
            cur_state = str(item.get("state") or "")
            raw_item = raw_by_num.get(item.get("number")) or {}
            cur_review = raw_item.get("reviewDecision")

            event_name = _classify_transition(kind, prev_state.get(url), cur_state, cur_review)
            next_state[url] = {
                "kind": kind,
                "state": cur_state,
                "reviewDecision": cur_review,
                "session": rec.get("session"),
            }

            if event_name:
                raw_local = rec.get("local")
                local: dict[str, Any] = raw_local if isinstance(raw_local, dict) else {}
                raw_unsealed = local.get("unsealed")
                unsealed: dict[str, Any] = raw_unsealed if isinstance(raw_unsealed, dict) else {}
                raw_ext = rec.get("ext")
                ext: dict[str, Any] = raw_ext if isinstance(raw_ext, dict) else {}
                agent = str(unsealed.get("agent") or ext.get("agent") or "pi")
                sid = rec.get("session")
                open_cmd = build_open_command(agent, str(sid)) if sid else None
                events.append(
                    {
                        "event": event_name,
                        "kind": kind,
                        "number": item.get("number"),
                        "title": item.get("title"),
                        "url": url,
                        "old_state": (prev_state.get(url) or {}).get("state"),
                        "new_state": cur_state,
                        "review_decision": cur_review,
                        "session": sid,
                        "agent": agent,
                        "rex_block": unsealed.get("rex_block"),
                        "open_command": open_cmd,
                    }
                )

    _save_state(s_path, next_state)
    return events


def dispatch_hook(command: str, event: dict[str, Any]) -> int:
    """Invoke a user-supplied shell hook with COLOPHON_* event variables."""
    env = dict(os.environ)
    env["COLOPHON_EVENT"] = str(event.get("event") or "")
    env["COLOPHON_URL"] = str(event.get("url") or "")
    env["COLOPHON_TITLE"] = str(event.get("title") or "")
    env["COLOPHON_SESSION_ID"] = str(event.get("session") or "")
    env["COLOPHON_AGENT"] = str(event.get("agent") or "")
    env["COLOPHON_REX_BLOCK"] = str(event.get("rex_block") or "")
    open_cmd = event.get("open_command")
    env["COLOPHON_OPEN_CMD"] = " ".join(open_cmd) if isinstance(open_cmd, list) else ""
    res = subprocess.run(["sh", "-c", command], env=env)
    return res.returncode


def run_watch_loop(
    *,
    repo: str | None = None,
    limit: int = 30,
    interval: int = 30,
    once: bool = False,
    remote: str | None = None,
    state_path: Path | None = None,
    on_event: str | None = None,
    emit: Callable[[dict[str, Any]], None] | None = None,
) -> list[dict[str, Any]]:
    all_events: list[dict[str, Any]] = []
    while True:
        batch = poll_once(repo=repo, limit=limit, remote=remote, state_path=state_path)
        for ev in batch:
            all_events.append(ev)
            if emit:
                emit(ev)
            if on_event:
                dispatch_hook(on_event, ev)
        if once:
            return all_events
        time.sleep(max(1, interval))
