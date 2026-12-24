"""Tenant-scoped Hybrid RAG search tool producing trust-tagged EvidenceItems."""

from __future__ import annotations

from typing import Any

from agent_platform.kb.retriever import HybridRetriever
from agent_platform.security.prompt_boundary import EvidenceItem
from agent_platform.tools.protocol import ToolContext, ToolOutput


class KBSearchTool:
    """Governed knowledge base search tool bound strictly to `context.principal.tenant_id`."""

    def __init__(self, retriever: HybridRetriever) -> None:
        self._retriever = retriever

    @property
    def name(self) -> str:
        return "kb_search"

    @property
    def description(self) -> str:
        return (
            "Search tenant-isolated internal knowledge documents using Hybrid RRF (vector + BM25)."
        )

    @property
    def requires_approval(self) -> bool:
        return False

    @property
    def is_write(self) -> bool:
        return False

    @property
    def is_external_sink(self) -> bool:
        return False

    async def execute(self, arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        """Execute hybrid search scoped to the authenticated principal's tenant."""
        query = str(arguments.get("query", "")).strip()
        if not query:
            raise ValueError("kb_search requires a non-empty 'query' argument")
        raw_top_k = arguments.get("top_k", 5)
        top_k = max(1, min(int(raw_top_k), 20))

        hits = self._retriever.search(context.principal.tenant_id, query, top_k=top_k)
        evidence_items = tuple(
            EvidenceItem(
                evidence_id=f"KB{idx}",
                source=f"{hit.source} ({hit.heading})",
                trust_level=hit.trust_level,
                content=hit.content,
                metadata={
                    "doc_id": hit.doc_id,
                    "chunk_id": hit.chunk_id,
                    "title": hit.title,
                    "score": hit.score,
                    "vector_rank": hit.vector_rank,
                    "bm25_rank": hit.bm25_rank,
                },
            )
            for idx, hit in enumerate(hits, start=1)
        )
        return ToolOutput(
            tool_name=self.name,
            succeeded=True,
            data={
                "tenant_id": context.principal.tenant_id,
                "query": query,
                "hit_count": len(hits),
                "hits": [hit.model_dump(mode="json") for hit in hits],
            },
            evidence=evidence_items,
        )
