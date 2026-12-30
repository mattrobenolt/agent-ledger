"""Vertical domain modules with lightweight explicit artifact and runtime protocols."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Protocol

from colophon.core.spec import is_hash64, subject_hash

from . import claude as claude_mod
from . import codex as codex_mod
from . import git as git_mod
from . import github as github_mod
from . import linear as linear_mod
from . import pi as pi_mod
from . import pi_roam as pi_roam_mod
from . import rex as rex_mod

if TYPE_CHECKING:
    import click

    from colophon.core.context import AgentContext, EnvSignals
    from colophon.core.enrich import RuntimeEnrichment


class ArtifactModule(Protocol):
    """Artifact domain integration (git commit/patch, GitHub PR/issue, ...)."""

    name: str
    local_key: str
    cli_group: click.Group | None

    def parse_target(self, target: str) -> tuple[list[str], dict[str, Any] | None]: ...

    def reverse_match(
        self, target_hashes: set[str], *, search_dirs: list[str]
    ) -> dict[str, Any] | None: ...

    def decorate_local(
        self, info: dict[str, Any], *, pubkey_line: str | None
    ) -> dict[str, Any]: ...


class RuntimeModule(Protocol):
    """Agent runtime integration (pi, claude, codex, rex)."""

    name: str
    agent: str

    def detect_env(self, env: Mapping[str, str]) -> EnvSignals | None: ...

    def open_command(self, session_id: str) -> list[str] | None: ...

    def enrich_entry(
        self,
        *,
        session_id: str,
        agent_type: str | None,
        deep_enrich: bool,
        public_only: bool,
        entry_ts: str | None = None,
        unsealed: dict[str, Any] | None = None,
    ) -> RuntimeEnrichment | None: ...

    def metadata(self, ctx: AgentContext) -> dict[str, Any]: ...


ARTIFACT_MODULES: list[ArtifactModule] = [git_mod, github_mod, linear_mod]
RUNTIME_MODULES: list[RuntimeModule] = [pi_roam_mod, pi_mod, claude_mod, codex_mod, rex_mod]


def resolve_target(target: str) -> tuple[list[str], dict[str, dict[str, Any]]]:
    """Resolve any target via registered artifact modules, returning hashes + local metadata."""
    for module in ARTIFACT_MODULES:
        hashes, info = module.parse_target(target)
        if hashes:
            artifacts = {module.local_key: info} if info else {}
            return hashes, artifacts

    stripped = target.strip()
    if is_hash64(stripped.lower()):
        return [stripped.lower()], {}
    return [subject_hash(stripped)], {}


def build_open_command(agent: str | None, session_id: str) -> list[str] | None:
    """Return the resume command for an agent harness, if registered."""
    for module in RUNTIME_MODULES:
        if agent is not None and agent != module.agent:
            continue
        command = module.open_command(session_id)
        if command:
            return command
    return None
