"""Sign and queue a DSSE + in-toto v1 attestation (plain or age-sealed) into the local outbox."""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .config import get_bool_setting
from .db import LedgerDB, utc_now
from .seal import resolve_recipients, seal_json
from .signing import read_pubkey_line, resolve_signing_key, sign_statement
from .spec import build_statement, subject_hash
from .sync import spawn_background_sync

if TYPE_CHECKING:
    from .context import AgentContext


def _extra_recipients() -> list[str]:
    raw = os.environ.get("COLOPHON_RECIPIENTS", "").strip()
    if not raw:
        return []
    return [line.strip() for line in raw.splitlines() if line.strip()]


def _runtime_metadata(ctx: AgentContext) -> dict[str, Any]:
    from colophon.modules import RUNTIME_MODULES  # noqa: PLC0415

    metadata: dict[str, Any] = {}
    for module in RUNTIME_MODULES:
        metadata.update(module.metadata(ctx))
    return metadata


def record_attestation(
    ctx: AgentContext,
    *,
    subject_uri: str,
    alias_uris: list[tuple[str, str]] | None = None,
    relations: list[tuple[str, str]] | None = None,
    ext: dict[str, Any] | None = None,
    signing_key: Path | None = None,
    seal: bool | None = None,
    recipients: list[str] | None = None,
    auto_sync: bool = True,
) -> str:
    """Build, optionally age-seal, SSH-sign (DSSE), cache locally, and background-sync."""
    key_path = signing_key or resolve_signing_key()
    if not key_path:
        raise RuntimeError(
            "No SSH signing key found. Set COLOPHON_SIGNING_KEY or git user.signingkey."
        )

    should_seal = (
        seal if seal is not None else get_bool_setting("seal", "COLOPHON_SEAL", default=True)
    )
    sealed_blob: str | None = None
    public_session: str | None = ctx.session_id

    if should_seal:
        pubkey = read_pubkey_line(key_path)
        rcpts = recipients if recipients is not None else resolve_recipients(pubkey)
        # Bind primary subject digest inside the encrypted JSON to prevent ciphertext transplant.
        secret_meta: dict[str, Any] = {
            "subject": subject_hash(subject_uri),
            "session": ctx.session_id,
            "agent": ctx.agent,
        }
        if ctx.agent_name:
            secret_meta["name"] = ctx.agent_name
        if ctx.model:
            secret_meta["model"] = ctx.model
        secret_meta.update(_runtime_metadata(ctx))
        sealed_blob = seal_json(secret_meta, recipients=rcpts)
        public_session = None

    public_ext = dict(ext) if ext else {}
    if get_bool_setting("public_meta", "COLOPHON_PUBLIC_META", default=False):
        public_ext.setdefault("agent", ctx.agent)
        if ctx.model:
            public_ext.setdefault("model", ctx.model)

    stmt = build_statement(
        subject_uri=subject_uri,
        session_id=public_session,
        ts=utc_now(),
        alias_uris=alias_uris,
        relations=relations,
        sealed=sealed_blob,
        ext=public_ext or None,
    )
    envelope = sign_statement(stmt, signing_key=key_path)
    with LedgerDB() as db:
        eid = db.put_entry(envelope, synced=False, local_session_id=ctx.session_id)

    if auto_sync:
        spawn_background_sync()
    return eid
