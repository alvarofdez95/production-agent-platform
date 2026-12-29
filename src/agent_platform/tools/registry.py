"""Single reusable ToolRegistry initialized once during application lifespan."""

from __future__ import annotations

from agent_platform.config import PlatformSettings
from agent_platform.kb.retriever import HybridRetriever
from agent_platform.llm.gateway import ModelGateway
from agent_platform.security.hitl import HITLTokenSigner
from agent_platform.security.pii import PIIRedactor
from agent_platform.security.sql_guard import SQLGuard
from agent_platform.storage.database import DatabaseBackend
from agent_platform.tools.kb_tool import KBSearchTool
from agent_platform.tools.mcp_tool import GovernedMCPToolAdapter, GovernedMCPToolBus
from agent_platform.tools.protocol import GovernedTool
from agent_platform.tools.sql_tool import SQLAnalyticsTool


class ToolRegistry:
    """Immutable application-scoped registry of all governed tools."""

    def __init__(
        self,
        *,
        retriever: HybridRetriever,
        kb_tool: KBSearchTool,
        sql_tool: SQLAnalyticsTool,
        mcp_bus: GovernedMCPToolBus,
        hitl_signer: HITLTokenSigner,
    ) -> None:
        self._retriever = retriever
        self._kb_tool = kb_tool
        self._sql_tool = sql_tool
        self._mcp_bus = mcp_bus
        self._hitl_signer = hitl_signer
        self._tools: dict[str, GovernedTool] = {
            kb_tool.name: kb_tool,
            sql_tool.name: sql_tool,
        }
        for descriptor in mcp_bus.list_tools():
            adapter = GovernedMCPToolAdapter(mcp_bus, descriptor)
            self._tools[adapter.name] = adapter

    @property
    def retriever(self) -> HybridRetriever:
        return self._retriever

    @property
    def sql_tool(self) -> SQLAnalyticsTool:
        return self._sql_tool

    @property
    def mcp_bus(self) -> GovernedMCPToolBus:
        return self._mcp_bus

    @property
    def hitl_signer(self) -> HITLTokenSigner:
        return self._hitl_signer

    def get(self, name: str) -> GovernedTool:
        tool = self._tools.get(name)
        if tool is None:
            raise KeyError(f"Tool '{name}' is not registered")
        return tool

    def list_names(self) -> tuple[str, ...]:
        return tuple(sorted(self._tools))

    def has_tool(self, name: str) -> bool:
        return name in self._tools


def build_default_tool_registry(
    *,
    backend: DatabaseBackend,
    settings: PlatformSettings,
    gateway: ModelGateway | None = None,
) -> ToolRegistry:
    """Create the single lifespan-scoped ToolRegistry wiring KB, SQL, MCP, and HITL signer."""
    pii_redactor = PIIRedactor(pseudonym_secret=settings.pii_pseudonym_secret.get_secret_value())
    retriever = HybridRetriever(backend, pii_redactor=pii_redactor)
    kb_tool = KBSearchTool(retriever)
    sql_tool = SQLAnalyticsTool(
        backend,
        sql_guard=SQLGuard(dialect=backend.dialect),
        gateway=gateway,
        nl_to_sql_model=settings.llm_default_model,
    )
    hitl_signer = HITLTokenSigner(
        secret=settings.hitl_hmac_secret.get_secret_value(),
        default_ttl_seconds=settings.hitl_approval_ttl_seconds,
    )
    mcp_bus = GovernedMCPToolBus(
        backend=backend,
        hitl_signer=hitl_signer,
        remote_mcp_url=settings.mcp_server_url,
    )
    return ToolRegistry(
        retriever=retriever,
        kb_tool=kb_tool,
        sql_tool=sql_tool,
        mcp_bus=mcp_bus,
        hitl_signer=hitl_signer,
    )
