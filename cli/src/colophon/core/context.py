"""Extract agent session context from environment variables."""

from __future__ import annotations

import os
import socket
from collections.abc import Mapping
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


@dataclass(frozen=True)
class EnvSignals:
    """Environment signals reported by a runtime module (all fields optional)."""

    session_id: str | None = None
    agent: str | None = None
    agent_name: str | None = None
    model: str | None = None
    provider: str | None = None
    session_file: str | None = None
    rex_block: str | None = None


def detect_context(env: Mapping[str, str] | None = None) -> AgentContext | None:
    """Return AgentContext if running inside an agent session, else None."""
    from colophon.modules import RUNTIME_MODULES  # noqa: PLC0415

    e = env if env is not None else os.environ

    signals: list[EnvSignals] = []
    for module in RUNTIME_MODULES:
        signal = module.detect_env(e)
        if signal is not None:
            signals.append(signal)

    session_id: str | None = None
    agent_default: str | None = None
    for signal in signals:
        if session_id is None and signal.session_id:
            session_id = signal.session_id
        if agent_default is None and signal.agent:
            agent_default = signal.agent
    if not session_id:
        return None

    def pick(field: str) -> str | None:
        for signal in signals:
            value = getattr(signal, field)
            if value:
                return str(value)
        return None

    agent = e.get("AI_AGENT") or e.get("COLOPHON_AGENT") or agent_default or "agent"
    agent_name = e.get("COLOPHON_NAME") or pick("agent_name") or e.get("AGENT_NAME") or None
    model = pick("model") or e.get("COLOPHON_MODEL") or e.get("AGENT_MODEL") or None
    provider = pick("provider") or e.get("COLOPHON_PROVIDER") or e.get("AGENT_PROVIDER") or None
    session_file = (
        pick("session_file")
        or e.get("COLOPHON_SESSION_FILE")
        or e.get("AGENT_SESSION_FILE")
        or None
    )
    rex_block = pick("rex_block") or None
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
