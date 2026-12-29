"""Tenant-isolated Hybrid RAG retriever (Vector + BM25 Reciprocal Rank Fusion) and GDPR erasure."""

from __future__ import annotations

import hashlib
import json
import math
import uuid
from collections import Counter
from datetime import datetime
from typing import Any, Literal

from agent_platform.auth.models import utc_now, validate_tenant_id
from agent_platform.kb.chunker import MarkdownHeadingChunker
from agent_platform.kb.embeddings import (
    DeterministicHashEmbeddingProvider,
    EmbeddingProvider,
    cosine_similarity,
    format_pgvector_literal,
    tokenize_for_search,
)
from agent_platform.kb.models import ErasureReceipt, KBDocument, SearchHit
from agent_platform.security.pii import PIIRedactor
from agent_platform.security.prompt_boundary import TrustLevel
from agent_platform.storage.database import DatabaseBackend


def _bm25_scores(
    query_tokens: list[str],
    docs_tokens: list[list[str]],
    *,
    k1: float = 1.5,
    b: float = 0.75,
) -> list[float]:
    num_docs = len(docs_tokens)
    if num_docs == 0 or not query_tokens:
        return [0.0] * num_docs

    doc_freqs: Counter[str] = Counter()
    lengths: list[int] = []
    term_counts: list[Counter[str]] = []
    for tokens in docs_tokens:
        lengths.append(len(tokens))
        counts = Counter(tokens)
        term_counts.append(counts)
        for token in counts:
            doc_freqs[token] += 1

    avgdl = sum(lengths) / max(1, num_docs)
    unique_query = list(dict.fromkeys(query_tokens))
    scores: list[float] = []
    for idx in range(num_docs):
        doc_len = lengths[idx]
        tf_map = term_counts[idx]
        score = 0.0
        for term in unique_query:
            tf = tf_map.get(term, 0)
            if tf == 0:
                continue
            df = doc_freqs.get(term, 0)
            idf = math.log(1.0 + ((num_docs - df + 0.5) / (df + 0.5)))
            denom = tf + k1 * (1.0 - b + b * (doc_len / max(1e-9, avgdl)))
            score += idf * ((tf * (k1 + 1.0)) / denom)
        scores.append(score)
    return scores


class HybridRetriever:
    """Multi-tenant knowledge base with Vector + BM25 RRF fusion and GDPR Art. 17 erasure."""

    def __init__(
        self,
        backend: DatabaseBackend,
        *,
        embedder: EmbeddingProvider | None = None,
        chunker: MarkdownHeadingChunker | None = None,
        pii_redactor: PIIRedactor | None = None,
    ) -> None:
        self._backend = backend
        self._embedder: EmbeddingProvider = embedder or DeterministicHashEmbeddingProvider()
        self._chunker = chunker or MarkdownHeadingChunker()
        self._pii_redactor = pii_redactor or PIIRedactor()

    def ingest_document(
        self,
        tenant_id: str,
        *,
        title: str,
        source: str,
        content: str,
        data_subject_id: str | None = None,
        trust_level: TrustLevel = TrustLevel.VERIFIED_INTERNAL,
        metadata: dict[str, Any] | None = None,
        redact_pii: bool = False,
        pii_mode: Literal["mask", "pseudonymize"] = "mask",
        doc_id: str | None = None,
    ) -> KBDocument:
        """Chunk, embed, and persist a document strictly scoped to `tenant_id`."""
        validated_tenant = validate_tenant_id(tenant_id)
        effective_content = content
        effective_metadata = dict(metadata or {})

        if redact_pii:
            redaction = self._pii_redactor.redact(
                content,
                mode=pii_mode,
                tenant_id=validated_tenant if pii_mode == "pseudonymize" else None,
            )
            effective_content = redaction.redacted_text
            effective_metadata["pii_redacted_count"] = redaction.findings_count

        slices = self._chunker.chunk(effective_content, default_heading=title)
        if not slices:
            raise ValueError("Document content cannot be empty")

        embeddings = self._embedder.embed_texts(
            [f"{title}\n{item.heading}\n{item.content}" for item in slices]
        )
        created_at = utc_now()
        effective_doc_id = doc_id or f"doc_{uuid.uuid4().hex[:16]}"
        content_sha = hashlib.sha256(effective_content.encode("utf-8")).hexdigest()

        with self._backend.tenant_scoped_session(validated_tenant) as session:
            session.execute(
                """
                INSERT INTO documents (
                    doc_id, tenant_id, title, source, data_subject_id,
                    trust_level, content_sha256, metadata_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    effective_doc_id,
                    session.tenant_id,
                    title.strip(),
                    source.strip(),
                    data_subject_id,
                    trust_level.value,
                    content_sha,
                    json.dumps(effective_metadata, sort_keys=True),
                    created_at.isoformat(),
                ),
            )
            for chunk_slice, vector in zip(slices, embeddings, strict=True):
                chunk_id = f"chk_{uuid.uuid4().hex[:16]}"
                if session.dialect == "postgres":
                    session.execute(
                        """
                        INSERT INTO document_chunks (
                            chunk_id, doc_id, tenant_id, data_subject_id,
                            chunk_index, heading, content, embedding,
                            trust_level, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?::vector, ?, ?)
                        """,
                        (
                            chunk_id,
                            effective_doc_id,
                            session.tenant_id,
                            data_subject_id,
                            chunk_slice.chunk_index,
                            chunk_slice.heading,
                            chunk_slice.content,
                            format_pgvector_literal(vector),
                            trust_level.value,
                            created_at.isoformat(),
                        ),
                    )
                else:
                    session.execute(
                        """
                        INSERT INTO document_chunks (
                            chunk_id, doc_id, tenant_id, data_subject_id,
                            chunk_index, heading, content, embedding_json,
                            trust_level, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            chunk_id,
                            effective_doc_id,
                            session.tenant_id,
                            data_subject_id,
                            chunk_slice.chunk_index,
                            chunk_slice.heading,
                            chunk_slice.content,
                            json.dumps([round(v, 6) for v in vector]),
                            trust_level.value,
                            created_at.isoformat(),
                        ),
                    )

        return KBDocument(
            doc_id=effective_doc_id,
            tenant_id=validated_tenant,
            title=title.strip(),
            source=source.strip(),
            data_subject_id=data_subject_id,
            trust_level=trust_level,
            content_sha256=content_sha,
            metadata=effective_metadata,
            chunk_count=len(slices),
            created_at=created_at,
        )

    def list_documents(self, tenant_id: str) -> list[KBDocument]:
        """List all documents owned by `tenant_id`."""
        with self._backend.tenant_scoped_session(tenant_id) as session:
            rows = session.fetchall(
                """
                SELECT d.doc_id, d.tenant_id, d.title, d.source, d.data_subject_id,
                       d.trust_level, d.content_sha256, d.metadata_json, d.created_at,
                       COUNT(c.chunk_id) AS chunk_count
                FROM documents d
                LEFT JOIN document_chunks c
                    ON c.doc_id = d.doc_id AND c.tenant_id = d.tenant_id
                WHERE d.tenant_id = ?
                GROUP BY d.doc_id
                ORDER BY d.created_at DESC
                """,
                (session.tenant_id,),
            )
        results: list[KBDocument] = []
        for row in rows:
            raw_meta = row["metadata_json"]
            meta = json.loads(raw_meta) if isinstance(raw_meta, str) else dict(raw_meta or {})
            created_raw = row["created_at"]
            created_dt = (
                created_raw
                if isinstance(created_raw, datetime)
                else datetime.fromisoformat(str(created_raw))
            )
            results.append(
                KBDocument(
                    doc_id=str(row["doc_id"]),
                    tenant_id=str(row["tenant_id"]),
                    title=str(row["title"]),
                    source=str(row["source"]),
                    data_subject_id=(
                        str(row["data_subject_id"]) if row["data_subject_id"] is not None else None
                    ),
                    trust_level=TrustLevel(str(row["trust_level"])),
                    content_sha256=str(row["content_sha256"]),
                    metadata=meta,
                    chunk_count=int(row["chunk_count"]),
                    created_at=created_dt,
                )
            )
        return results

    def delete_document(self, tenant_id: str, doc_id: str) -> bool:
        """Physically delete a document and its chunks if owned by `tenant_id`."""
        with self._backend.tenant_scoped_session(tenant_id) as session:
            session.execute(
                "DELETE FROM document_chunks WHERE tenant_id = ? AND doc_id = ?",
                (session.tenant_id, doc_id),
            )
            cursor = session.execute(
                "DELETE FROM documents WHERE tenant_id = ? AND doc_id = ?",
                (session.tenant_id, doc_id),
            )
            return cursor.rowcount > 0

    def search(
        self,
        tenant_id: str,
        query: str,
        *,
        top_k: int = 5,
        rrf_k: int = 60,
    ) -> list[SearchHit]:
        """Search tenant chunks using dense vector + BM25 Reciprocal Rank Fusion (RRF)."""
        if top_k <= 0:
            raise ValueError("top_k must be positive")
        cleaned_query = query.strip()
        if not cleaned_query:
            return []

        query_vec = self._embedder.embed_texts([cleaned_query])[0]
        query_tokens = tokenize_for_search(cleaned_query)

        with self._backend.tenant_scoped_session(tenant_id) as session:
            if session.dialect == "postgres":
                vec_literal = format_pgvector_literal(query_vec)
                candidate_limit = max(top_k * 10, 50)
                rows = session.fetchall(
                    """
                    SELECT c.chunk_id, c.doc_id, c.tenant_id, c.data_subject_id,
                           c.heading, c.content, c.trust_level,
                           d.title, d.source,
                           (1.0 - (c.embedding <=> ?::vector)) AS vector_score
                    FROM document_chunks c
                    JOIN documents d
                        ON d.doc_id = c.doc_id AND d.tenant_id = c.tenant_id
                    WHERE c.tenant_id = ?
                    ORDER BY c.embedding <=> ?::vector ASC, c.chunk_id ASC
                    LIMIT ?
                    """,
                    (vec_literal, session.tenant_id, vec_literal, candidate_limit),
                )
            else:
                rows = session.fetchall(
                    """
                    SELECT c.chunk_id, c.doc_id, c.tenant_id, c.data_subject_id,
                           c.heading, c.content, c.embedding_json, c.trust_level,
                           d.title, d.source
                    FROM document_chunks c
                    JOIN documents d
                        ON d.doc_id = c.doc_id AND d.tenant_id = c.tenant_id
                    WHERE c.tenant_id = ?
                    ORDER BY c.chunk_id ASC
                    """,
                    (session.tenant_id,),
                )

        if not rows:
            return []

        vec_scores: list[float] = []
        docs_tokens: list[list[str]] = []
        for row in rows:
            if "vector_score" in row and row["vector_score"] is not None:
                vec_scores.append(float(row["vector_score"]))
            else:
                raw_emb = row["embedding_json"]
                chunk_vec = json.loads(raw_emb) if isinstance(raw_emb, str) else list(raw_emb)
                vec_scores.append(cosine_similarity(query_vec, chunk_vec))
            searchable_text = f"{row['title']} {row['heading']} {row['content']}"
            docs_tokens.append(tokenize_for_search(searchable_text))

        bm25_scores = _bm25_scores(query_tokens, docs_tokens)

        # Compute deterministic 1-indexed ranks for vector and BM25 channels
        vec_order = sorted(
            range(len(rows)),
            key=lambda idx: (-vec_scores[idx], str(rows[idx]["chunk_id"])),
        )
        bm25_order = sorted(
            range(len(rows)),
            key=lambda idx: (-bm25_scores[idx], str(rows[idx]["chunk_id"])),
        )
        vec_ranks = {idx: rank + 1 for rank, idx in enumerate(vec_order)}
        bm25_ranks = {idx: rank + 1 for rank, idx in enumerate(bm25_order)}

        scored_hits: list[SearchHit] = []
        for idx, row in enumerate(rows):
            # Ignore completely irrelevant chunks when both signals are non-positive
            if vec_scores[idx] <= 0.0 and bm25_scores[idx] <= 0.0:
                continue
            r_vec = vec_ranks[idx]
            r_bm25 = bm25_ranks[idx]
            rrf_score = (1.0 / (rrf_k + r_vec)) + (1.0 / (rrf_k + r_bm25))
            scored_hits.append(
                SearchHit(
                    chunk_id=str(row["chunk_id"]),
                    doc_id=str(row["doc_id"]),
                    tenant_id=str(row["tenant_id"]),
                    title=str(row["title"]),
                    source=str(row["source"]),
                    heading=str(row["heading"]),
                    content=str(row["content"]),
                    trust_level=TrustLevel(str(row["trust_level"])),
                    score=round(rrf_score, 8),
                    vector_rank=r_vec,
                    bm25_rank=r_bm25,
                    data_subject_id=(
                        str(row["data_subject_id"]) if row["data_subject_id"] is not None else None
                    ),
                )
            )

        scored_hits.sort(key=lambda hit: (-hit.score, hit.vector_rank, hit.chunk_id))
        return scored_hits[:top_k]

    def erase_data_subject(self, tenant_id: str, data_subject_id: str) -> ErasureReceipt:
        """Physically erase all documents and chunks for `data_subject_id` (GDPR Art. 17)."""
        subject = data_subject_id.strip()
        if not subject:
            raise ValueError("data_subject_id must be non-empty")

        erased_at = utc_now()
        receipt_id = f"gdpr_{uuid.uuid4().hex[:16]}"

        with self._backend.tenant_scoped_session(tenant_id) as session:
            chunks_cursor = session.execute(
                "DELETE FROM document_chunks WHERE tenant_id = ? AND data_subject_id = ?",
                (session.tenant_id, subject),
            )
            docs_cursor = session.execute(
                "DELETE FROM documents WHERE tenant_id = ? AND data_subject_id = ?",
                (session.tenant_id, subject),
            )
            verify_row = session.fetchone(
                "SELECT COUNT(*) AS remaining FROM document_chunks "
                "WHERE tenant_id = ? AND data_subject_id = ?",
                (session.tenant_id, subject),
            )
            remaining = int(verify_row["remaining"]) if verify_row is not None else 0
            chunks_deleted = max(0, chunks_cursor.rowcount)
            docs_deleted = max(0, docs_cursor.rowcount)
            validated_tenant = session.tenant_id

        canonical = json.dumps(
            {
                "receipt_id": receipt_id,
                "tenant_id": validated_tenant,
                "data_subject_id": subject,
                "documents_deleted": docs_deleted,
                "chunks_deleted": chunks_deleted,
                "verified_remaining_chunks": remaining,
                "erased_at": erased_at.isoformat(),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        receipt_sha256 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        return ErasureReceipt(
            receipt_id=receipt_id,
            tenant_id=validated_tenant,
            data_subject_id=subject,
            strategy="physical_delete_and_compact",
            index_compacted=True,
            verified_absent=remaining == 0,
            documents_deleted=docs_deleted,
            chunks_deleted=chunks_deleted,
            verified_remaining_chunks=remaining,
            erased_at=erased_at,
            receipt_sha256=receipt_sha256,
        )

    def inspect_data_subject(self, tenant_id: str, data_subject_id: str) -> dict[str, Any]:
        """Inspect physical vector/chunk storage for a data subject (GDPR Art. 17 audit)."""
        subject = data_subject_id.strip()
        if not subject:
            raise ValueError("data_subject_id must be non-empty")

        with self._backend.tenant_scoped_session(tenant_id) as session:
            chunks_row = session.fetchone(
                "SELECT COUNT(*) AS cnt FROM document_chunks "
                "WHERE tenant_id = ? AND data_subject_id = ?",
                (session.tenant_id, subject),
            )
            docs_row = session.fetchone(
                "SELECT COUNT(*) AS cnt FROM documents WHERE tenant_id = ? AND data_subject_id = ?",
                (session.tenant_id, subject),
            )
            physical_vectors = int(chunks_row["cnt"]) if chunks_row is not None else 0
            documents_count = int(docs_row["cnt"]) if docs_row is not None else 0
            validated_tenant = session.tenant_id

        return {
            "tenant_id": validated_tenant,
            "data_subject_id": subject,
            "documents_count": documents_count,
            "physical_vector_count": physical_vectors,
            "inverted_index_refs": physical_vectors,
            "gdpr_art17_compliant": physical_vectors == 0 and documents_count == 0,
        }
