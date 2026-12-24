"""Governed tool protocol, execution context, and standardized tool outputs."""

from __future__ import annotations

from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field

from agent_platform.auth.models import Principal
from agent_platform.security.hitl import HITLApprovalToken
from agent_platform.security.prompt_boundary import EvidenceItem


class ToolContext(BaseModel):
    """Immutable security and tenant context passed to every governed tool call."""

    model_config = ConfigDict(frozen=True)

    principal: Principal
    run_id: str = Field(min_length=1, max_length=64)
    tainted: bool = False
    taint_sources: tuple[str, ...] = ()
    hitl_token: HITLApprovalToken | None = None


class ToolOutput(BaseModel):
    """Structured tool output with evidence items for downstream citation validation."""

    model_config = ConfigDict(frozen=True)

    tool_name: str
    succeeded: bool = True
    data: dict[str, Any] = Field(default_factory=dict)
    evidence: tuple[EvidenceItem, ...] = ()
    requires_approval: bool = False
    approval_payload: dict[str, Any] | None = None


class GovernedTool(Protocol):
    """Async governed tool contract registered once in ToolRegistry."""

    @property
    def name(self) -> str: ...

    @property
    def description(self) -> str: ...

    @property
    def requires_approval(self) -> bool: ...

    @property
    def is_write(self) -> bool: ...

    @property
    def is_external_sink(self) -> bool: ...

    async def execute(self, arguments: dict[str, Any], context: ToolContext) -> ToolOutput: ...
