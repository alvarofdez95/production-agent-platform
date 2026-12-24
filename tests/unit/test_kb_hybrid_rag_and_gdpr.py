"""Unit tests for Hybrid RAG RRF retrieval, tenant isolation, and GDPR Art. 17 erasure."""

from __future__ import annotations

import pytest

from agent_platform.auth import TenantRecord
from agent_platform.kb import (
    DeterministicHashEmbeddingProvider,
    HybridRetriever,
    MarkdownHeadingChunker,
    cosine_similarity,
    format_pgvector_literal,
)
from agent_platform.security import PIIRedactor, TrustLevel
from agent_platform.storage import SQLiteBackend, TenantRepository


def test_markdown_chunker_and_deterministic_embeddings() -> None:
    chunker = MarkdownHeadingChunker(max_chars=120, overlap_chars=20)
    md = (
        "# Política de Seguridad\n"
        "## Control de Acceso\n"
        + ("Todos los accesos usan autenticación fuerte y RLS en PostgreSQL. " * 4)
        + "\n## Retención de Datos\n"
        "El derecho de supresión RGPD Art. 17 elimina los vectores físicamente.\n"
    )
    slices = chunker.chunk(md)
    assert len(slices) >= 3
    assert slices[0].heading == "Política de Seguridad > Control de Acceso"
    assert slices[-1].heading == "Política de Seguridad > Retención de Datos"

    embedder = DeterministicHashEmbeddingProvider(dimensions=64)
    vecs = embedder.embed_texts(
        [
            "facturación trimestral europea",
            "facturacion trimestral europa",
            "receta de cocina japonesa",
        ]
    )
    assert len(vecs[0]) == 64
    sim_related = cosine_similarity(vecs[0], vecs[1])
    sim_unrelated = cosine_similarity(vecs[0], vecs[2])
    assert sim_related > sim_unrelated
    literal = format_pgvector_literal(vecs[0][:3])
    assert literal.startswith("[") and literal.endswith("]")


def test_hybrid_rrf_ingest_search_tenant_isolation_and_gdpr_art17_erasure() -> None:
    backend = SQLiteBackend(":memory:")
    backend.initialize()
    try:
        tenants = TenantRepository(backend)
        tenants.create_tenant(TenantRecord(tenant_id="acme", name="Acme"))
        tenants.create_tenant(TenantRecord(tenant_id="beta-corp", name="Beta Corp"))

        retriever = HybridRetriever(
            backend,
            pii_redactor=PIIRedactor(pseudonym_secret="kb-secret"),
        )

        # Ingest documents for acme (including one linked to data_subject_id with PII)
        doc_subject = retriever.ingest_document(
            "acme",
            title="Expediente Cliente María",
            source="crm/maria.md",
            content=(
                "# Expediente María\n"
                "Titular con DNI 12345678Z solicita reembolso prioritario de contrato cloud UE.\n"
            ),
            data_subject_id="subj_maria_01",
            trust_level=TrustLevel.VERIFIED_INTERNAL,
            redact_pii=True,
        )
        doc_policy = retriever.ingest_document(
            "acme",
            title="Política SLA Acme",
            source="docs/sla.md",
            content=(
                "# SLA Empresarial\n"
                "El tiempo máximo de respuesta en incidentes críticos es de 15 minutos.\n"
            ),
            trust_level=TrustLevel.VERIFIED_INTERNAL,
        )
        # Ingest sensitive document for beta-corp with overlapping keywords
        retriever.ingest_document(
            "beta-corp",
            title="Confidencial Beta Reembolso",
            source="beta/secret.md",
            content=(
                "# Confidencial Beta\n"
                "Reembolso prioritario secreto de beta-corp por 900.000 EUR para proyecto Alpha.\n"
            ),
            data_subject_id="subj_maria_01",
            trust_level=TrustLevel.VERIFIED_INTERNAL,
        )

        assert doc_subject.chunk_count == 1
        assert doc_subject.metadata["pii_redacted_count"] == 1
        assert len(retriever.list_documents("acme")) == 2
        assert len(retriever.list_documents("beta-corp")) == 1

        # Hybrid RRF search ranks exact relevant doc top-1 and never leaks beta-corp or raw DNI
        hits = retriever.search("acme", "reembolso prioritario contrato cloud", top_k=5)
        assert hits
        assert hits[0].doc_id == doc_subject.doc_id
        assert hits[0].score > 0
        assert hits[0].vector_rank >= 1 and hits[0].bm25_rank >= 1
        assert "[REDACTED_DNI]" in hits[0].content
        assert "12345678Z" not in hits[0].content
        assert all(hit.tenant_id == "acme" for hit in hits)
        assert all("900.000 EUR" not in hit.content for hit in hits)

        # Cross-tenant delete MUST fail and leave beta-corp untouched
        beta_docs = retriever.list_documents("beta-corp")
        assert retriever.delete_document("acme", beta_docs[0].doc_id) is False
        assert len(retriever.list_documents("beta-corp")) == 1

        # GDPR Art. 17 physical erasure for subj_maria_01 inside acme
        receipt = retriever.erase_data_subject("acme", "subj_maria_01")
        assert receipt.tenant_id == "acme"
        assert receipt.data_subject_id == "subj_maria_01"
        assert receipt.documents_deleted == 1
        assert receipt.chunks_deleted == 1
        assert receipt.verified_remaining_chunks == 0
        assert len(receipt.receipt_sha256) == 64

        # Zero ghost vectors remain for subj_maria_01 in acme
        post_erasure_hits = retriever.search(
            "acme", "reembolso prioritario contrato cloud", top_k=5
        )
        assert all(hit.doc_id != doc_subject.doc_id for hit in post_erasure_hits)
        assert [d.doc_id for d in retriever.list_documents("acme")] == [doc_policy.doc_id]

        # beta-corp's document with the same data_subject_id is completely untouched!
        beta_hits = retriever.search("beta-corp", "reembolso prioritario proyecto Alpha", top_k=5)
        assert len(beta_hits) == 1
        assert "900.000 EUR" in beta_hits[0].content

        with pytest.raises(ValueError, match="non-empty"):
            retriever.erase_data_subject("acme", "   ")
    finally:
        backend.close()
