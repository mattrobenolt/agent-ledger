"""Pi Roam runtime module: environment detection, session links, and transcript enrichment."""

from __future__ import annotations

import contextlib
import json
import os
import sys
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from colophon.core.config import get_str_setting
from colophon.core.context import EnvSignals
from colophon.core.enrich import RuntimeEnrichment

if TYPE_CHECKING:
    from colophon.core.context import AgentContext

name: str = "pi-roam"
agent: str = "pi-roam"

_PI_ROAM_HINT_VARS = (
    "PI_ROAM_SESSION_ID",
    "PI_ROAM_URL",
    "PI_ROAM_SESSION_URL",
    "PI_ROAM_TRANSCRIPT",
    "PI_ROAM_SESSION_FILE",
    "PI_ROAM_MODEL",
    "PI_ROAM_PROVIDER",
    "PI_ROAM_NAME",
)


def _is_pi_roam_env(env: Mapping[str, str]) -> bool:
    explicit = (env.get("COLOPHON_AGENT") or env.get("AI_AGENT") or "").strip().lower()
    if explicit == "pi-roam":
        return True
    return any(bool(env.get(var)) for var in _PI_ROAM_HINT_VARS)


def detect_env(env: Mapping[str, str]) -> EnvSignals | None:
    if not _is_pi_roam_env(env):
        return None
    session_id = (
        env.get("PI_ROAM_SESSION_ID")
        or env.get("COLOPHON_SESSION_ID")
        or env.get("AGENT_SESSION_ID")
        or None
    )
    if not session_id:
        return None
    return EnvSignals(
        session_id=session_id,
        agent="pi-roam",
        agent_name=env.get("PI_ROAM_NAME") or env.get("COLOPHON_NAME") or None,
        model=env.get("PI_ROAM_MODEL") or env.get("COLOPHON_MODEL") or None,
        provider=env.get("PI_ROAM_PROVIDER") or env.get("COLOPHON_PROVIDER") or None,
        session_file=(
            env.get("PI_ROAM_TRANSCRIPT")
            or env.get("PI_ROAM_SESSION_FILE")
            or env.get("COLOPHON_SESSION_FILE")
            or None
        ),
    )


def resolve_session_url(session_id: str, *, explicit_url: str | None = None) -> str | None:
    if explicit_url:
        return explicit_url.strip() or None
    base = get_str_setting("pi_roam_url", "PI_ROAM_URL")
    if not base:
        return None
    return f"{base.rstrip('/')}/sessions/{session_id}"


def open_command(session_id: str, *, session_url: str | None = None) -> list[str] | None:
    url = resolve_session_url(session_id, explicit_url=session_url)
    if not url:
        return None
    opener = "open" if sys.platform == "darwin" else "xdg-open"
    return [opener, url]


def find_pi_roam_session_file(session_id: str, *, hint_path: str | None = None) -> str | None:
    """Locate a local Pi Roam transcript file from an explicit hint or PI_ROAM_SESSIONS_DIR."""
    if hint_path:
        candidate = Path(hint_path).expanduser()
        if candidate.is_file():
            return str(candidate)
    if not session_id or len(session_id) < 6:
        return None
    sessions_dir = os.environ.get("PI_ROAM_SESSIONS_DIR", "").strip()
    if not sessions_dir:
        return None
    root = Path(sessions_dir).expanduser()
    if not root.is_dir():
        return None
    for pattern in (f"*{session_id}*.jsonl", f"*/*{session_id}*.jsonl"):
        for match in root.glob(pattern):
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


def enrich_session(
    session_id: str,
    *,
    entry_ts: str | None = None,
    hint_path: str | None = None,
) -> dict[str, Any] | None:
    """Read local Pi Roam JSONL transcript metadata and match the closest line to `entry_ts`."""
    path_str = find_pi_roam_session_file(session_id, hint_path=hint_path)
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
                if not isinstance(obj, dict):
                    continue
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
                elif target_epoch is not None and obj.get("timestamp"):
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
    del deep_enrich
    if public_only or not session_id or agent_type != "pi-roam":
        return None

    local: dict[str, Any] = {}
    search_dirs: list[str] = []

    hint_path = (
        str(unsealed["session_file"])
        if isinstance(unsealed, dict) and unsealed.get("session_file")
        else None
    )
    session_info = enrich_session(session_id, entry_ts=entry_ts, hint_path=hint_path)
    if session_info:
        local["pi_roam_session_file"] = session_info["file"]
        local["pi_roam"] = session_info
        if session_info.get("cwd"):
            search_dirs.append(str(session_info["cwd"]))

    explicit_url = (
        str(unsealed["session_url"])
        if isinstance(unsealed, dict) and unsealed.get("session_url")
        else None
    )
    session_url = resolve_session_url(session_id, explicit_url=explicit_url)
    if session_url:
        local["pi_roam_session_url"] = session_url

    if not local:
        return None
    return RuntimeEnrichment(local=local, search_dirs=search_dirs)


def metadata(ctx: AgentContext) -> dict[str, Any]:
    if ctx.agent != "pi-roam":
        return {}
    out: dict[str, Any] = {}
    if ctx.session_file:
        out["session_file"] = ctx.session_file
    explicit_url = os.environ.get("PI_ROAM_SESSION_URL", "").strip() or None
    session_url = resolve_session_url(ctx.session_id, explicit_url=explicit_url)
    if session_url:
        out["session_url"] = session_url
    return out
