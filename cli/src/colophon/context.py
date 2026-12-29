"""Extract agent session context from environment variables."""

from __future__ import annotations

import os
import socket
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class AgentContext:
    session_id: str
    agent: str
    agent_name: str | None
    model: str | None
    provider: str | None
    session_file: str | None
    rex_block: str | None
    host: str
    cwd: str

    def html_comment(self) -> str:
        parts = [f"session={self.session_id}", f"agent={self.agent}"]
        if self.agent_name:
            parts.append(f"name={self.agent_name}")
        if self.model:
            parts.append(f"model={self.model}")
        return f"<!-- colophon: {' '.join(parts)} -->"


def detect_context(env: dict[str, str] | None = None) -> AgentContext | None:
    """Return AgentContext if running inside an agent session, else None."""
    e = env if env is not None else os.environ

    session_id = (
        e.get("PI_SESSION_ID")
        or e.get("COLOPHON_SESSION_ID")
        or e.get("AGENT_SESSION_ID")
        or e.get("CLAUDE_SESSION_ID")
    )
    if not session_id:
        return None

    agent = (
        e.get("AI_AGENT")
        or e.get("COLOPHON_AGENT")
        or (
            "pi"
            if (e.get("PI_SESSION_ID") or e.get("COLOPHON_SESSION_ID"))
            else "claude"
            if e.get("CLAUDE_SESSION_ID")
            else "agent"
        )
    )
    agent_name = e.get("COLOPHON_NAME") or e.get("PI_PEER_NAME") or e.get("AGENT_NAME") or None
    model = e.get("PI_MODEL") or e.get("AGENT_MODEL") or None
    provider = e.get("PI_PROVIDER") or e.get("AGENT_PROVIDER") or None
    session_file = e.get("PI_SESSION_FILE") or e.get("AGENT_SESSION_FILE") or None
    rex_block = e.get("REX_BLOCK") or None
    host = socket.gethostname()
    try:
        cwd = str(Path.cwd())
    except OSError:
        cwd = e.get("PWD", "")

    return AgentContext(
        session_id=session_id,
        agent=agent,
        agent_name=agent_name,
        model=model,
        provider=provider,
        session_file=session_file,
        rex_block=rex_block,
        host=host,
        cwd=cwd,
    )
