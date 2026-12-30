"""Pi runtime module: environment detection, session transcripts, and resume command."""

from __future__ import annotations

import contextlib
import json
import os
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from colophon.core.context import EnvSignals
from colophon.core.enrich import RuntimeEnrichment

if TYPE_CHECKING:
    from colophon.core.context import AgentContext

name: str = "pi"
agent: str = "pi"


def detect_env(env: Mapping[str, str]) -> EnvSignals | None:
    pi_session = env.get("PI_SESSION_ID")
    colophon_session = env.get("COLOPHON_SESSION_ID")
    agent_session = env.get("AGENT_SESSION_ID")
    session_id = pi_session or colophon_session or agent_session or None
    default_agent = "pi" if (pi_session or colophon_session) else None
    signals = EnvSignals(
        session_id=session_id,
        agent=default_agent,
        agent_name=env.get("PI_PEER_NAME") or None,
        model=env.get("PI_MODEL") or None,
        provider=env.get("PI_PROVIDER") or None,
        session_file=env.get("PI_SESSION_FILE") or None,
    )
    if (
        signals.session_id is None
        and signals.agent_name is None
        and signals.model is None
        and signals.provider is None
        and signals.session_file is None
    ):
        return None
    return signals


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


def _iso_to_epoch(ts: str) -> float | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts).timestamp()
    except ValueError:
        return None


def enrich_session(session_id: str, *, entry_ts: str | None = None) -> dict[str, Any] | None:
    """Read local pi session metadata and locate the exact JSONL line matching `entry_ts`."""
    path_str = find_pi_session_file(session_id)
    if not path_str:
        return None
    info: dict[str, Any] = {"file": path_str}
    target_epoch = _iso_to_epoch(entry_ts) if entry_ts else None
    best_line: int | None = None
    best_delta = 120.0

    with (
        contextlib.suppress(OSError),
        Path(path_str).open(encoding="utf-8", errors="replace") as fh,
    ):
        for lineno, line in enumerate(fh, start=1):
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
                elif target_epoch is not None and t == "message":
                    msg = obj.get("message")
                    if isinstance(msg, dict) and msg.get("role") in ("assistant", "toolResult"):
                        line_epoch = _iso_to_epoch(str(obj.get("timestamp") or ""))
                        if line_epoch is not None:
                            delta = target_epoch - line_epoch
                            if -5.0 <= delta <= best_delta:
                                best_delta = abs(delta)
                                best_line = lineno

    if best_line is not None:
        info["line"] = best_line
    return info


def enrich_entry(
    *,
    session_id: str,
    agent_type: str | None,
    deep_enrich: bool,
    public_only: bool,
    entry_ts: str | None = None,
    unsealed: dict[str, Any] | None = None,
) -> RuntimeEnrichment | None:
    del deep_enrich, unsealed
    if public_only or not session_id or agent_type not in (None, "pi"):
        return None
    meta = enrich_session(session_id, entry_ts=entry_ts)
    if meta:
        local: dict[str, Any] = {"pi": meta, "pi_session_file": meta["file"]}
        search_dirs = [str(meta["cwd"])] if meta.get("cwd") else []
        return RuntimeEnrichment(local=local, search_dirs=search_dirs)
    return None


def open_command(session_id: str) -> list[str]:
    return ["pi", "--session", session_id]


def metadata(ctx: AgentContext) -> dict[str, Any]:
    del ctx
    return {}
