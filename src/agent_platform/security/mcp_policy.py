"""MCP tool governance: allow-list, anti-poisoning, schema_pin rug-pull guard, and TaintGuard."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Sequence
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from agent_platform.security.hitl import HITLApprovalToken, HITLTokenSigner
from agent_platform.security.prompt_boundary import (
    EvidenceItem,
    TrustLevel,
    detect_prompt_injection,
    normalize_unicode,
)


class MCPPolicyError(Exception):
    """Raised when an MCP tool descriptor or invocation violates security policy."""

    status_code: int = 403

    def __init__(self, message: str, *, error_code: str = "mcp_policy_violation") -> None:
        super().__init__(message)
        self.message = message
        self.error_code = error_code


class MCPToolDescriptor(BaseModel):
    """Metadata describing an MCP tool and its risk classification."""

    model_config = ConfigDict(frozen=True)

    name: str = Field(min_length=1, max_length=80)
    description: str = Field(min_length=1, max_length=1000)
    input_schema: dict[str, Any] = Field(default_factory=dict)
    requires_approval: bool = False
    is_write: bool = False
    is_external_sink: bool = False


def compute_tool_schema_hash(descriptor: MCPToolDescriptor) -> str:
    """Compute a deterministic SHA-256 fingerprint of a tool descriptor to block rug pulls."""
    canonical = json.dumps(
        {
            "name": descriptor.name,
            "description": normalize_unicode(descriptor.description),
            "input_schema": descriptor.input_schema,
            "requires_approval": descriptor.requires_approval,
            "is_write": descriptor.is_write,
            "is_external_sink": descriptor.is_external_sink,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class TaintGuard(BaseModel):
    """Tracks untrusted evidence contamination and blocks write or external-sink actions."""

    model_config = ConfigDict(frozen=True)

    tainted: bool = False
    taint_sources: tuple[str, ...] = ()

    @classmethod
    def from_evidence(cls, items: Sequence[EvidenceItem]) -> TaintGuard:
        """Mark execution tainted if any evidence is external_untrusted or carries injections."""
        reasons: list[str] = []
        for item in items:
            if item.trust_level == TrustLevel.EXTERNAL_UNTRUSTED:
                reasons.append(f"{item.evidence_id}:external_untrusted")
            signals = detect_prompt_injection(item.content)
            if signals:
                reasons.append(f"{item.evidence_id}:{','.join(signals)}")
        return cls(tainted=bool(reasons), taint_sources=tuple(reasons))

    def assert_can_invoke(self, descriptor: MCPToolDescriptor) -> None:
        """Block write or external-sink tools when execution context is tainted."""
        if self.tainted and (descriptor.is_write or descriptor.is_external_sink):
            raise MCPPolicyError(
                (
                    f"TaintGuard blocked '{descriptor.name}' because context is tainted "
                    f"({'; '.join(self.taint_sources)})"
                ),
                error_code="taint_guard_blocked",
            )


class MCPToolPolicy:
    """Enforces allow-list, anti-poisoning, schema pinning (MCP04), TaintGuard, and HITL."""

    def __init__(
        self,
        *,
        allowed_tools: Iterable[str],
        pinned_hashes: dict[str, str] | None = None,
        hitl_signer: HITLTokenSigner | None = None,
    ) -> None:
        self._allowed_tools = frozenset(name.strip() for name in allowed_tools if name.strip())
        self._pinned_hashes: dict[str, str] = dict(pinned_hashes or {})
        self._hitl_signer = hitl_signer

    @property
    def pinned_hashes(self) -> dict[str, str]:
        return dict(self._pinned_hashes)

    def is_allowed(self, tool_name: str) -> bool:
        """Return True when `tool_name` belongs to this policy's explicit allow-list."""
        return tool_name in self._allowed_tools

    def _scan_for_poisoning(self, descriptor: MCPToolDescriptor) -> None:
        serialized_schema = json.dumps(descriptor.input_schema, sort_keys=True, ensure_ascii=False)
        combined = f"{descriptor.description}\n{serialized_schema}"
        signals = detect_prompt_injection(combined)
        if signals:
            joined = ", ".join(signals)
            raise MCPPolicyError(
                f"Tool '{descriptor.name}' rejected due to suspected poisoning ({joined})",
                error_code="mcp_tool_poisoning",
            )

    def pin_descriptor(self, descriptor: MCPToolDescriptor) -> str:
        """Validate a clean allow-listed tool descriptor and pin its SHA-256 schema hash."""
        if descriptor.name not in self._allowed_tools:
            raise MCPPolicyError(
                f"Tool '{descriptor.name}' is not in the MCP allow-list",
                error_code="mcp_tool_not_allowed",
            )
        self._scan_for_poisoning(descriptor)
        digest = compute_tool_schema_hash(descriptor)
        self._pinned_hashes[descriptor.name] = digest
        return digest

    def validate_descriptor(self, descriptor: MCPToolDescriptor) -> str:
        """Verify allow-list, anti-poisoning, and pinned schema hash (blocks rug pull MCP04)."""
        if descriptor.name not in self._allowed_tools:
            raise MCPPolicyError(
                f"Tool '{descriptor.name}' is not in the MCP allow-list",
                error_code="mcp_tool_not_allowed",
            )
        self._scan_for_poisoning(descriptor)
        actual_hash = compute_tool_schema_hash(descriptor)
        expected_hash = self._pinned_hashes.get(descriptor.name)
        if expected_hash is not None and actual_hash != expected_hash:
            raise MCPPolicyError(
                (
                    f"Schema pin mismatch for MCP tool '{descriptor.name}' "
                    "(suspected rug pull / MCP04)"
                ),
                error_code="mcp_schema_rug_pull",
            )
        return actual_hash

    def filter_descriptors(
        self, descriptors: Sequence[MCPToolDescriptor]
    ) -> list[MCPToolDescriptor]:
        """Return only allow-listed, clean, schema-verified tool descriptors."""
        approved: list[MCPToolDescriptor] = []
        for descriptor in descriptors:
            try:
                self.validate_descriptor(descriptor)
            except MCPPolicyError:
                continue
            approved.append(descriptor)
        return approved

    def authorize_call(
        self,
        descriptor: MCPToolDescriptor,
        *,
        arguments: dict[str, Any],
        tenant_id: str,
        run_id: str,
        tainted: bool = False,
        taint_sources: tuple[str, ...] = (),
        hitl_token: HITLApprovalToken | None = None,
        now: datetime | None = None,
    ) -> None:
        """Authorize an MCP tool invocation across policy, schema pin, taint, and HITL layers."""
        self.validate_descriptor(descriptor)

        guard = TaintGuard(
            tainted=tainted,
            taint_sources=taint_sources or (("context_tainted",) if tainted else ()),
        )
        guard.assert_can_invoke(descriptor)

        if descriptor.requires_approval:
            if self._hitl_signer is None:
                raise MCPPolicyError(
                    f"Tool '{descriptor.name}' requires HITL approval but no signer is configured",
                    error_code="hitl_signer_missing",
                )
            if hitl_token is None:
                raise MCPPolicyError(
                    f"Tool '{descriptor.name}' requires a valid HMAC-signed HITL approval token",
                    error_code="hitl_approval_required",
                )
            self._hitl_signer.verify_and_consume(
                hitl_token,
                expected_run_id=run_id,
                expected_tenant_id=tenant_id,
                expected_tool_name=descriptor.name,
                arguments=arguments,
                now=now,
            )
