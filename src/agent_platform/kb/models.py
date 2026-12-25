"""Domain models for documents, chunks, hybrid RRF hits, and GDPR erasure receipts."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from agent_platform.auth.models import utc_now, validate_tenant_id
from agent_platform.security.prompt_boundary import TrustLevel


class KBDocument(BaseModel):
    """Ingested tenant-scoped knowledge base document metadata."""

    model_config = ConfigDict(frozen=True)

    doc_id: str
    tenant_id: str
    title: str
    source: str
    data_subject_id: str | None = None
    trust_level: TrustLevel = TrustLevel.VERIFIED_INTERNAL
    content_sha256: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    chunk_count: int = 0
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("tenant_id")
    @classmethod
    def _check_tenant(cls, value: str) -> str:
        return validate_tenant_id(value)


class KBChunk(BaseModel):
    """Embedded structural chunk stored in `document_chunks`."""

    model_config = ConfigDict(frozen=True)

    chunk_id: str
    doc_id: str
    tenant_id: str
    data_subject_id: str | None = None
    chunk_index: int
    heading: str
    content: str
    embedding: tuple[float, ...]
    trust_level: TrustLevel = TrustLevel.VERIFIED_INTERNAL
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("tenant_id")
    @classmethod
    def _check_tenant(cls, value: str) -> str:
        return validate_tenant_id(value)


class SearchHit(BaseModel):
    """Ranked Hybrid RRF search result combining dense vector and BM25 lexical scores."""

    model_config = ConfigDict(frozen=True)

    chunk_id: str
    doc_id: str
    tenant_id: str
    title: str
    source: str
    heading: str
    content: str
    trust_level: TrustLevel
    score: float
    vector_rank: int
    bm25_rank: int
    data_subject_id: str | None = None


class ErasureReceipt(BaseModel):
    """Signed verifiable proof of physical GDPR Art. 17 erasure with zero ghost vectors."""

    model_config = ConfigDict(frozen=True)

    receipt_id: str
    tenant_id: str
    data_subject_id: str
    strategy: Literal["physical_delete_and_compact"] = "physical_delete_and_compact"
    index_compacted: bool = True
    verified_absent: bool = True
    documents_deleted: int
    chunks_deleted: int
    verified_remaining_chunks: int
    erased_at: datetime
    receipt_sha256: str
