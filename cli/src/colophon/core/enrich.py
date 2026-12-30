"""Client-side enrichment: reconstruct local signer, artifacts, and runtime context from GUIDs."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .seal import unseal_json
from .signing import enrich_signer_from_allowed_signers, ssh_pubkey_fingerprint, verify_dsse
from .spec import decode_statement, entry_id


@dataclass
class RuntimeEnrichment:
    """Local metadata contributed by a runtime module during entry normalization."""

    local: dict[str, Any] = field(default_factory=dict)
    search_dirs: list[str] = field(default_factory=list)


def _signer_key_and_fp(envelope: dict[str, Any]) -> tuple[str | None, str]:
    for sig in envelope.get("signatures") or []:
        keyid = sig.get("keyid") if isinstance(sig, dict) else None
        if isinstance(keyid, str) and keyid.strip():
            try:
                return keyid, ssh_pubkey_fingerprint(keyid)
            except ValueError:
                return keyid, keyid
    return None, "unknown"


def normalize_entry(
    entry: dict[str, Any],
    *,
    source: str,
    artifacts: dict[str, dict[str, Any]] | None = None,
    include_envelope: bool = False,
    deep_enrich: bool = False,
    public_only: bool = False,
) -> dict[str, Any]:
    """Uniform record shape for both local cache hits and remote ledger hits."""
    from colophon.modules import ARTIFACT_MODULES, RUNTIME_MODULES  # noqa: PLC0415

    env = entry.get("envelope", entry)
    stmt = decode_statement(env)
    pred = stmt.get("predicate", {})
    subjects = stmt.get("subject") or []
    all_hashes = {
        str((s.get("digest") or {}).get("sha256", "")).lower()
        for s in subjects
        if isinstance(s, dict)
    }
    primary_hash = (subjects[0].get("digest") or {}).get("sha256") if subjects else None
    session_id = str(pred.get("session") or (pred.get("actor") or {}).get("session") or "")
    pubkey_line, signer_fp = _signer_key_and_fp(env)

    artifact_infos = artifacts or {}
    local: dict[str, Any] = {}
    sealed_raw = pred.get("sealed")
    is_sealed = isinstance(sealed_raw, str) and bool(sealed_raw)
    agent_type: str | None = (
        str(pred["ext"]["agent"])
        if isinstance(pred.get("ext"), dict) and pred["ext"].get("agent")
        else None
    )
    if is_sealed and not public_only:
        unsealed = unseal_json(sealed_raw)
        # Strictly require bound subject digest to match this statement (anti-transplant).
        if unsealed and unsealed.get("subject") == primary_hash:
            local["unsealed"] = unsealed
            if not session_id and unsealed.get("session"):
                session_id = str(unsealed["session"])
            if unsealed.get("agent"):
                agent_type = str(unsealed["agent"])

    if pubkey_line and not public_only:
        identity = enrich_signer_from_allowed_signers(pubkey_line)
        if identity:
            local["signer_identity"] = identity

    unsealed_dict = local.get("unsealed") if isinstance(local.get("unsealed"), dict) else None
    entry_ts = str(pred.get("ts") or "") or None
    runtime_search_dirs: list[str] = []
    for module in RUNTIME_MODULES:
        enrichment = module.enrich_entry(
            session_id=session_id,
            agent_type=agent_type,
            deep_enrich=deep_enrich,
            public_only=public_only,
            entry_ts=entry_ts,
            unsealed=unsealed_dict,
        )
        if enrichment is not None:
            local.update(enrichment.local)
            runtime_search_dirs.extend(enrichment.search_dirs)

    if not public_only and (deep_enrich or (not artifact_infos and runtime_search_dirs)):
        search_dirs = [*runtime_search_dirs, str(Path.cwd())]
        for module in ARTIFACT_MODULES:
            if artifact_infos.get(module.local_key) is not None:
                continue
            found = module.reverse_match(all_hashes, search_dirs=search_dirs)
            if found:
                local[module.local_key] = found

    for module in ARTIFACT_MODULES:
        info = artifact_infos.get(module.local_key)
        if info:
            local[module.local_key] = module.decorate_local(dict(info), pubkey_line=pubkey_line)

    out: dict[str, Any] = {
        "id": entry.get("id") or entry_id(env),
        "source": source,
        "verified": verify_dsse(env),
        "signer": signer_fp,
        "session": session_id or None,
        "sealed": is_sealed,
        "subject": primary_hash,
        "ts": pred.get("ts"),
        "local": local,
    }
    if pred.get("relations"):
        out["relations"] = pred["relations"]
    if pred.get("ext"):
        out["ext"] = pred["ext"]
    if include_envelope:
        out["envelope"] = env
    return out
