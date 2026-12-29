"""Sign and queue an opaque DSSE + in-toto v1 attestation into the local outbox/cache."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from .db import LedgerDB, utc_now
from .signing import resolve_signing_key, sign_statement
from .spec import build_statement
from .sync import spawn_background_sync

if TYPE_CHECKING:
    from .context import AgentContext


def record_attestation(
    ctx: AgentContext,
    *,
    subject_uri: str,
    alias_uris: list[str] | None = None,
    alias_of_uri: str | None = None,
    ext: dict[str, Any] | None = None,
    signing_key: Path | None = None,
    auto_sync: bool = True,
) -> str:
    """Build, SSH-sign (DSSE), cache locally, and optionally background-sync an opaque entry."""
    key_path = signing_key or resolve_signing_key()
    if not key_path:
        raise RuntimeError(
            "No SSH signing key found. Set AGENT_LEDGER_SIGNING_KEY or git user.signingkey."
        )

    stmt = build_statement(
        subject_uri=subject_uri,
        session_id=ctx.session_id,
        ts=utc_now(),
        alias_uris=alias_uris,
        alias_of_uri=alias_of_uri,
        ext=ext,
    )
    envelope = sign_statement(stmt, signing_key=key_path)
    with LedgerDB() as db:
        eid = db.put_entry(envelope, synced=False)

    if auto_sync:
        spawn_background_sync()
    return eid
