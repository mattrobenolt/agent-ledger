"""Rex runtime module: orthogonal REX_BLOCK metadata capture."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from colophon.core.context import EnvSignals

if TYPE_CHECKING:
    from colophon.core.context import AgentContext
    from colophon.core.enrich import RuntimeEnrichment

name: str = "rex"
agent: str = "rex"


def detect_env(env: Mapping[str, str]) -> EnvSignals | None:
    block = env.get("REX_BLOCK")
    if not block:
        return None
    return EnvSignals(rex_block=block)


def open_command(session_id: str) -> list[str] | None:
    del session_id
    return None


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
    return {"rex_block": ctx.rex_block} if ctx.rex_block else {}


def enrich(ctx: AgentContext) -> dict[str, Any]:
    """Alias for the rex metadata helper."""
    return metadata(ctx)
