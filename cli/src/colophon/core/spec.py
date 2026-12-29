"""DSSE + in-toto Statement v1 protocol helpers (opaque public predicate)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from typing import Any

IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
PREDICATE_TYPE_V1 = "https://github.com/mattrobenolt/colophon/provenance/v1"
SSHSIG_NAMESPACE = "colophon"

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def subject_hash(subject_uri: str) -> str:
    """Return the 64-hex digest for a canonical subject URI (HMAC if namespace key is set)."""
    ns_key = os.environ.get("COLOPHON_NAMESPACE_KEY")
    raw = subject_uri.encode("utf-8")
    if ns_key:
        return hmac.new(ns_key.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    return hashlib.sha256(raw).hexdigest()


def is_hash64(value: str) -> bool:
    return bool(_HEX64_RE.match(value))


def canonical_json(obj: object) -> bytes:
    """Deterministic UTF-8 JSON encoding."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def dsse_pae(payload_type: str, payload_bytes: bytes) -> bytes:
    """DSSE Pre-Authentication Encoding (PAE)."""
    pt = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt)).encode("ascii")
        + b" "
        + pt
        + b" "
        + str(len(payload_bytes)).encode("ascii")
        + b" "
        + payload_bytes
    )


def entry_id(dsse_envelope: dict[str, Any]) -> str:
    """Content-addressed 64-hex SHA-256 ID of a DSSE envelope."""
    return hashlib.sha256(canonical_json(dsse_envelope)).hexdigest()


def decode_statement(dsse_envelope: dict[str, Any]) -> dict[str, Any]:
    """Decode and parse the in-toto Statement from a DSSE envelope."""
    raw = base64.b64decode(dsse_envelope["payload"])
    return json.loads(raw.decode("utf-8"))


def build_statement(
    *,
    subject_uri: str,
    ts: str,
    session_id: str | None = None,
    alias_uris: list[tuple[str, str]] | None = None,
    relations: list[tuple[str, str]] | None = None,
    sealed: str | None = None,
    ext: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build an in-toto Statement v1 with hashed subjects, typed relations, and optional sealing."""
    subjects: list[dict[str, Any]] = [
        {"name": "primary", "digest": {"sha256": subject_hash(subject_uri)}}
    ]
    seen = {subjects[0]["digest"]["sha256"]}
    for name, uri in alias_uris or []:
        h = subject_hash(uri)
        if h not in seen:
            seen.add(h)
            subjects.append({"name": name, "digest": {"sha256": h}})

    predicate: dict[str, Any] = {"ts": ts}
    if session_id:
        predicate["session"] = session_id
    if relations:
        predicate["relations"] = [
            {"type": rel_type, "digest": subject_hash(uri)} for rel_type, uri in relations
        ]
    if sealed:
        predicate["sealed"] = sealed
    if ext:
        predicate["ext"] = ext

    return {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": PREDICATE_TYPE_V1,
        "predicate": predicate,
    }
