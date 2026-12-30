"""Claude runtime module: environment detection and resume command."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from colophon.core.context import EnvSignals

if TYPE_CHECKING:
    from colophon.core.context import AgentContext
    from colophon.core.enrich import RuntimeEnrichment

name: str = "claude"
agent: str = "claude"


def detect_env(env: Mapping[str, str]) -> EnvSignals | None:
    session_id = env.get("CLAUDE_SESSION_ID")
    if not session_id:
        return None
    return EnvSignals(session_id=session_id, agent="claude")


def open_command(session_id: str) -> list[str]:
    return ["claude", "--resume", session_id]


def enrich_entry(
    *,
    session_id: str,
    agent_type: str | None,
    deep_enrich: bool,
    public_only: bool,
    entry_ts: str | None = None,
    unsealed: dict[str, Any] | None = None,
) -> RuntimeEnrichment | None:
    del session_id, agent_type, deep_enrich, public_only, entry_ts, unsealed
    return None


def metadata(ctx: AgentContext) -> dict[str, Any]:
    del ctx
    return {}
