"""Governed Hybrid RAG (Vector + BM25 RRF) and GDPR Art. 17 physical erasure."""

from __future__ import annotations

from agent_platform.kb.chunker import ChunkSlice, MarkdownHeadingChunker
from agent_platform.kb.embeddings import (
    DeterministicHashEmbeddingProvider,
    EmbeddingProvider,
    cosine_similarity,
    format_pgvector_literal,
)
from agent_platform.kb.models import ErasureReceipt, KBChunk, KBDocument, SearchHit
from agent_platform.kb.retriever import HybridRetriever

__all__ = [
    "ChunkSlice",
    "DeterministicHashEmbeddingProvider",
    "EmbeddingProvider",
    "ErasureReceipt",
    "HybridRetriever",
    "KBChunk",
    "KBDocument",
    "MarkdownHeadingChunker",
    "SearchHit",
    "cosine_similarity",
    "format_pgvector_literal",
]
