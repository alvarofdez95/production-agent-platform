"""Declarative AgentSpec YAML catalog and bundled synthetic multi-tenant seed corpus."""

from __future__ import annotations

from collections.abc import Iterable
from functools import lru_cache
from importlib.resources import files
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from agent_platform.cost.pricing import MICRO_USD_PER_USD
from agent_platform.kb.retriever import HybridRetriever
from agent_platform.llm.protocol import parse_model_spec
from agent_platform.security.prompt_boundary import TrustLevel


class AgentSpec(BaseModel):
    """Versioned declarative specification of a governed enterprise agent."""

    model_config = ConfigDict(frozen=True)

    agent_id: str = Field(min_length=2, max_length=64)
    version: str = Field(default="1.0.0", min_length=1, max_length=32)
    name: str = Field(min_length=2, max_length=120)
    description: str = Field(min_length=4, max_length=600)
    system_prompt: str = Field(min_length=8)
    allowed_tools: tuple[str, ...] = ()
    hitl_tools: tuple[str, ...] = ()
    primary_model: str = "mock:deterministic-v1"
    fallback_models: tuple[str, ...] = ()
    max_steps: int = Field(default=4, ge=1, le=20)
    max_cost_usd: float = Field(default=0.25, gt=0.0, le=50.0)
    require_citations: bool = True
    tool_timeout_seconds: float = Field(default=10.0, gt=0.1, le=120.0)

    @model_validator(mode="after")
    def _validate_spec(self) -> AgentSpec:
        parse_model_spec(self.primary_model)
        for model_spec in self.fallback_models:
            parse_model_spec(model_spec)
        allowed = set(self.allowed_tools)
        for hitl_tool in self.hitl_tools:
            if hitl_tool not in allowed:
                raise ValueError(f"hitl_tool '{hitl_tool}' must also be listed in allowed_tools")
        return self

    @property
    def max_cost_micro_usd(self) -> int:
        return round(self.max_cost_usd * MICRO_USD_PER_USD)


class AgentCatalog:
    """In-memory catalog of validated AgentSpecs loaded from YAML resources."""

    def __init__(self, specs: Iterable[AgentSpec]) -> None:
        self._specs: dict[str, AgentSpec] = {}
        for spec in specs:
            self._specs[spec.agent_id] = spec
        if not self._specs:
            raise ValueError("AgentCatalog must contain at least one AgentSpec")

    @classmethod
    def from_directory(cls, directory: Path) -> AgentCatalog:
        specs: list[AgentSpec] = []
        for path in sorted(directory.glob("*.yaml")):
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError(f"Invalid AgentSpec YAML in {path.name}")
            specs.append(AgentSpec.model_validate(data))
        return cls(specs)

    def get(self, agent_id: str) -> AgentSpec:
        spec = self._specs.get(agent_id)
        if spec is None:
            raise KeyError(f"Unknown agent_id '{agent_id}'")
        return spec

    def list_specs(self) -> list[AgentSpec]:
        return [self._specs[key] for key in sorted(self._specs)]

    def has_agent(self, agent_id: str) -> bool:
        return agent_id in self._specs


@lru_cache(maxsize=1)
def load_default_agent_catalog() -> AgentCatalog:
    """Load bundled AgentSpecs from wheel resources (`agent_platform/data/agents`)."""
    agents_dir = files("agent_platform").joinpath("data", "agents")
    specs: list[AgentSpec] = []
    for entry in sorted(agents_dir.iterdir(), key=lambda item: item.name):
        if entry.name.endswith(".yaml"):
            data = yaml.safe_load(entry.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError(f"Invalid bundled AgentSpec YAML: {entry.name}")
            specs.append(AgentSpec.model_validate(data))
    return AgentCatalog(specs)


def seed_demo_documents(retriever: HybridRetriever) -> int:
    """Idempotently ingest bundled synthetic seed documents for demo tenants."""
    seed_dir = files("agent_platform").joinpath("data", "seed_documents")
    ingested = 0
    for entry in sorted(seed_dir.iterdir(), key=lambda item: item.name):
        if not entry.name.endswith(".yaml"):
            continue
        raw: Any = yaml.safe_load(entry.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            continue
        tenant_id = str(raw["tenant_id"])
        existing_ids = {doc.doc_id for doc in retriever.list_documents(tenant_id)}
        for doc in raw.get("documents", []):
            doc_id = str(doc["doc_id"])
            if doc_id in existing_ids:
                continue
            retriever.ingest_document(
                tenant_id,
                doc_id=doc_id,
                title=str(doc["title"]),
                source=str(doc["source"]),
                content=str(doc["content"]),
                trust_level=TrustLevel(str(doc.get("trust_level", "verified_internal"))),
            )
            ingested += 1
    return ingested
