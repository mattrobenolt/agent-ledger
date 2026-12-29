"""Pydantic v2 wire-format models and JSON Schema definitions for Colophon v1."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
PREDICATE_TYPE_V1 = "https://github.com/mattrobenolt/colophon/provenance/v1"

Hex64 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class InTotoDigest(BaseModel):
    model_config = ConfigDict(extra="allow")

    sha256: Hex64


class InTotoSubject(BaseModel):
    name: str = Field(min_length=1)
    digest: InTotoDigest


class ProvenanceRelation(BaseModel):
    type: str = Field(min_length=1)
    digest: Hex64


class ProvenancePredicate(BaseModel):
    model_config = ConfigDict(extra="allow")

    ts: str = Field(min_length=1)
    session: str | None = None
    relations: list[ProvenanceRelation] | None = Field(default=None, max_length=20)
    sealed: str | None = None
    ext: dict[str, Any] | None = None


class InTotoStatement(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    statement_type: Literal["https://in-toto.io/Statement/v1"] = Field(
        default=IN_TOTO_STATEMENT_TYPE, alias="_type"
    )
    subject: list[InTotoSubject] = Field(min_length=1, max_length=10)
    predicate_type: str = Field(default=PREDICATE_TYPE_V1, alias="predicateType")
    predicate: ProvenancePredicate


class DsseSignature(BaseModel):
    keyid: str = Field(min_length=1)
    sig: str = Field(min_length=1)


class DsseEnvelope(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    payload_type: Literal["application/vnd.in-toto+json"] = Field(
        default=IN_TOTO_PAYLOAD_TYPE, alias="payloadType"
    )
    payload: str = Field(min_length=1)
    signatures: list[DsseSignature] = Field(min_length=1, max_length=1)


class SealedPayload(BaseModel):
    model_config = ConfigDict(extra="allow")

    subject: Hex64
    session: str = Field(min_length=1)
    agent: str = Field(min_length=1)
    name: str | None = None
    model: str | None = None
    rex_block: str | None = None


class LogEntry(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: Hex64
    envelope: DsseEnvelope
    ingested_at: str | None = Field(default=None, alias="ingestedAt")


SCHEMA_MODELS: dict[str, type[BaseModel]] = {
    "envelope": DsseEnvelope,
    "statement": InTotoStatement,
    "predicate": ProvenancePredicate,
    "sealed": SealedPayload,
    "entry": LogEntry,
}
