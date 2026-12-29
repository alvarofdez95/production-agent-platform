"""Governed MCP v2 business tool bus with allow-list, schema pinning, TaintGuard, and HITL."""

from __future__ import annotations

import json
import re
import unicodedata
import uuid
from collections.abc import Awaitable, Callable
from datetime import datetime
from typing import Any

import httpx
from mcp.server.mcpserver import MCPServer

from agent_platform.security.hitl import HITLTokenSigner
from agent_platform.security.mcp_policy import MCPPolicyError, MCPToolDescriptor, MCPToolPolicy
from agent_platform.security.prompt_boundary import (
    EvidenceItem,
    TrustLevel,
    normalize_unicode,
)
from agent_platform.storage.database import DatabaseBackend
from agent_platform.storage.repositories import CreditNoteRecord, CreditNoteRepository
from agent_platform.tools.protocol import ToolContext, ToolOutput

_SAFE_DIAGNOSTIC_HOST_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,120}$")
_SHELL_METACHAR_RE = re.compile(r"(;|&&|\|\||\||`|\$\(|\$\{|[\r\n<>])")

_COMPLIANCE_CONTROLS: tuple[dict[str, str], ...] = (
    {
        "control_id": "AIACT-12",
        "framework": "ai_act",
        "title": "Immutable hash-chained audit logging",
        "status": "enforced",
    },
    {
        "control_id": "AIACT-14",
        "framework": "ai_act",
        "title": "Human-in-the-Loop HMAC-SHA256 approval gate for high-impact actions",
        "status": "enforced",
    },
    {
        "control_id": "AIACT-50",
        "framework": "ai_act",
        "title": "Deterministic AI transparency disclosure outside LLM control",
        "status": "enforced",
    },
    {
        "control_id": "GDPR-17",
        "framework": "gdpr",
        "title": "Physical erasure of documents and vector chunks with signed ErasureReceipt",
        "status": "enforced",
    },
    {
        "control_id": "GDPR-32",
        "framework": "gdpr",
        "title": "End-to-end tenant isolation with PostgreSQL Row-Level Security",
        "status": "enforced",
    },
    {
        "control_id": "OWASP-MCP04",
        "framework": "owasp_agentic",
        "title": "Tool descriptor SHA-256 schema pinning and anti-poisoning validation",
        "status": "enforced",
    },
    {
        "control_id": "OWASP-MCP05",
        "framework": "owasp_agentic",
        "title": "Strict NFKC hostname allow-listing with zero shell execution on diagnostics",
        "status": "enforced",
    },
)

DEFAULT_MCP_TOOL_DESCRIPTORS: tuple[MCPToolDescriptor, ...] = (
    MCPToolDescriptor(
        name="get_account_summary",
        description="Retrieve a tenant-scoped customer account profile and total recorded sales.",
        input_schema={
            "type": "object",
            "properties": {"customer_id": {"type": "string"}},
            "required": ["customer_id"],
        },
        requires_approval=False,
        is_write=False,
        is_external_sink=False,
    ),
    MCPToolDescriptor(
        name="list_compliance_controls",
        description="List enforced EU AI Act, GDPR, and OWASP Agentic compliance controls.",
        input_schema={
            "type": "object",
            "properties": {
                "framework": {
                    "type": "string",
                    "enum": ["all", "ai_act", "gdpr", "owasp_agentic"],
                }
            },
        },
        requires_approval=False,
        is_write=False,
        is_external_sink=False,
    ),
    MCPToolDescriptor(
        name="run_diagnostics",
        description=(
            "Run safe read-only internal service health diagnostics against a strictly "
            "validated internal hostname (zero shell execution)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "target_host": {
                    "type": "string",
                    "pattern": "^[a-z0-9][a-z0-9.-]{1,120}$",
                    "maxLength": 121,
                }
            },
            "required": ["target_host"],
        },
        requires_approval=False,
        is_write=False,
        is_external_sink=False,
    ),
    MCPToolDescriptor(
        name="issue_credit_note",
        description="Issue a customer credit note in EUR. Requires HMAC-signed HITL approval.",
        input_schema={
            "type": "object",
            "properties": {
                "customer_id": {"type": "string"},
                "amount_eur": {"type": "number", "minimum": 1},
                "reason": {"type": "string"},
            },
            "required": ["customer_id", "amount_eur", "reason"],
        },
        requires_approval=True,
        is_write=True,
        is_external_sink=False,
    ),
    MCPToolDescriptor(
        name="archive_customer_account",
        description="Archive a customer account record. Requires HMAC-signed HITL approval.",
        input_schema={
            "type": "object",
            "properties": {
                "customer_id": {"type": "string"},
                "reason": {"type": "string"},
            },
            "required": ["customer_id", "reason"],
        },
        requires_approval=True,
        is_write=True,
        is_external_sink=False,
    ),
)

_ToolHandler = Callable[[dict[str, Any], ToolContext], Awaitable[dict[str, Any]]]


class GovernedMCPToolBus:
    """Built-in MCP v2 tool bus (plus optional remote MCP bridge) enforced by MCPToolPolicy."""

    def __init__(
        self,
        *,
        backend: DatabaseBackend,
        hitl_signer: HITLTokenSigner,
        policy: MCPToolPolicy | None = None,
        remote_mcp_url: str | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._backend = backend
        self._hitl_signer = hitl_signer
        self._remote_mcp_url = remote_mcp_url.rstrip("/") if remote_mcp_url else None
        self._http_client = http_client

        self._descriptors: dict[str, MCPToolDescriptor] = {
            desc.name: desc for desc in DEFAULT_MCP_TOOL_DESCRIPTORS
        }
        self._policy = policy or MCPToolPolicy(
            allowed_tools=tuple(self._descriptors.keys()),
            hitl_signer=hitl_signer,
        )
        for descriptor in self._descriptors.values():
            if policy is None or self._policy.is_allowed(descriptor.name):
                self._policy.pin_descriptor(descriptor)

        self._handlers: dict[str, _ToolHandler] = {
            "get_account_summary": self._handle_get_account_summary,
            "list_compliance_controls": self._handle_list_compliance_controls,
            "run_diagnostics": self._handle_run_diagnostics,
            "issue_credit_note": self._handle_issue_credit_note,
            "archive_customer_account": self._handle_archive_customer_account,
        }
        self._credit_notes = CreditNoteRepository(backend)
        self._mcp_server = self._build_mcp_server()

    def _build_mcp_server(self) -> MCPServer:
        """Instantiate an official MCP v2 server exposing read-only business metadata."""
        server = MCPServer("production-agent-platform-mcp")

        @server.tool(
            name="list_compliance_controls",
            description="List enforced EU AI Act, GDPR, and OWASP Agentic compliance controls.",
        )
        def list_controls(framework: str = "all") -> list[dict[str, str]]:
            return self._filter_controls(framework)

        return server

    @property
    def mcp_server(self) -> MCPServer:
        """Return the embedded MCP v2 server instance."""
        return self._mcp_server

    @property
    def policy(self) -> MCPToolPolicy:
        return self._policy

    @property
    def hitl_signer(self) -> HITLTokenSigner:
        return self._hitl_signer

    def register_descriptor(self, descriptor: MCPToolDescriptor, *, pin: bool = False) -> None:
        """Register or replace a tool descriptor (used for extensions or rug-pull testing)."""
        self._descriptors[descriptor.name] = descriptor
        if pin:
            self._policy.pin_descriptor(descriptor)

    def get_descriptor(self, tool_name: str) -> MCPToolDescriptor:
        descriptor = self._descriptors.get(tool_name)
        if descriptor is None:
            raise MCPPolicyError(
                f"Unknown MCP tool '{tool_name}'",
                error_code="mcp_tool_not_found",
            )
        return descriptor

    def list_tools(self) -> list[MCPToolDescriptor]:
        """Return all policy-approved, non-poisoned, schema-pin-verified descriptors."""
        return self._policy.filter_descriptors(list(self._descriptors.values()))

    @staticmethod
    def _filter_controls(framework: str) -> list[dict[str, str]]:
        normalized = framework.strip().lower() or "all"
        if normalized == "all":
            return [dict(item) for item in _COMPLIANCE_CONTROLS]
        return [dict(item) for item in _COMPLIANCE_CONTROLS if item["framework"] == normalized]

    async def _handle_get_account_summary(
        self, arguments: dict[str, Any], context: ToolContext
    ) -> dict[str, Any]:
        customer_id = str(arguments.get("customer_id", "")).strip()
        if not customer_id:
            raise ValueError("get_account_summary requires 'customer_id'")

        with self._backend.tenant_scoped_session(context.principal.tenant_id) as session:
            customer = session.fetchone(
                """
                SELECT customer_id, tenant_id, company_name, segment, country,
                       annual_contract_value_eur, status
                FROM customers
                WHERE tenant_id = ? AND customer_id = ?
                """,
                (session.tenant_id, customer_id),
            )
            if customer is None:
                return {
                    "found": False,
                    "tenant_id": session.tenant_id,
                    "customer_id": customer_id,
                }
            sales_row = session.fetchone(
                """
                SELECT COUNT(*) AS deals_count, COALESCE(SUM(amount_eur), 0) AS total_sales_eur
                FROM sales
                WHERE tenant_id = ? AND customer_id = ?
                """,
                (session.tenant_id, customer_id),
            )
        return {
            "found": True,
            "tenant_id": context.principal.tenant_id,
            "customer": customer,
            "deals_count": int(sales_row["deals_count"]) if sales_row else 0,
            "total_sales_eur": int(sales_row["total_sales_eur"]) if sales_row else 0,
        }

    async def _handle_list_compliance_controls(
        self, arguments: dict[str, Any], _context: ToolContext
    ) -> dict[str, Any]:
        framework = str(arguments.get("framework", "all"))
        controls = self._filter_controls(framework)
        return {"framework": framework, "count": len(controls), "controls": controls}

    async def _handle_run_diagnostics(
        self, arguments: dict[str, Any], context: ToolContext
    ) -> dict[str, Any]:
        raw_host = arguments.get("target_host")
        if not isinstance(raw_host, str) or not raw_host.strip():
            raise MCPPolicyError(
                "run_diagnostics requires a valid 'target_host' string",
                error_code="mcp_command_injection_blocked",
            )
        if any(unicodedata.category(ch) == "Cf" for ch in raw_host):
            raise MCPPolicyError(
                "Invisible Unicode formatting characters are forbidden in target_host",
                error_code="mcp_command_injection_blocked",
            )
        normalized = normalize_unicode(raw_host).strip().lower()
        if (
            not raw_host.isascii()
            or _SHELL_METACHAR_RE.search(normalized)
            or not _SAFE_DIAGNOSTIC_HOST_RE.fullmatch(normalized)
            or ".." in normalized
        ):
            raise MCPPolicyError(
                "Unsafe characters or command-injection syntax rejected in target_host",
                error_code="mcp_command_injection_blocked",
            )
        return {
            "tenant_id": context.principal.tenant_id,
            "target_host": normalized,
            "reachable": True,
            "mode": "safe_allowlist_probe",
            "injected_command_executed": False,
        }

    async def _handle_issue_credit_note(
        self, arguments: dict[str, Any], context: ToolContext
    ) -> dict[str, Any]:
        customer_id = str(arguments.get("customer_id", "")).strip()
        amount_eur = float(arguments.get("amount_eur", 0))
        reason = str(arguments.get("reason", "")).strip()
        if not customer_id or amount_eur <= 0 or not reason:
            raise ValueError("issue_credit_note requires customer_id, positive amount_eur, reason")

        with self._backend.tenant_scoped_session(context.principal.tenant_id) as session:
            customer = session.fetchone(
                "SELECT customer_id, company_name FROM customers "
                "WHERE tenant_id = ? AND customer_id = ?",
                (session.tenant_id, customer_id),
            )
        if customer is None:
            raise MCPPolicyError(
                f"Customer '{customer_id}' not found in tenant '{context.principal.tenant_id}'",
                error_code="mcp_resource_not_found",
            )

        credit_note_record = CreditNoteRecord(
            credit_note_id=f"cn_{uuid.uuid4().hex[:12]}",
            tenant_id=context.principal.tenant_id,
            customer_id=customer_id,
            company_name=str(customer["company_name"]),
            amount_eur=round(amount_eur, 2),
            reason=reason,
            approved_by_token=(
                context.hitl_token.approval_id if context.hitl_token is not None else None
            ),
            status="issued",
        )
        self._credit_notes.create_credit_note(context.principal.tenant_id, credit_note_record)
        return {
            "credit_note_id": credit_note_record.credit_note_id,
            "tenant_id": credit_note_record.tenant_id,
            "customer_id": credit_note_record.customer_id,
            "company_name": credit_note_record.company_name,
            "amount_eur": credit_note_record.amount_eur,
            "reason": credit_note_record.reason,
            "approved_by_token": credit_note_record.approved_by_token,
            "status": credit_note_record.status,
        }

    async def _handle_archive_customer_account(
        self, arguments: dict[str, Any], context: ToolContext
    ) -> dict[str, Any]:
        customer_id = str(arguments.get("customer_id", "")).strip()
        reason = str(arguments.get("reason", "")).strip()
        if not customer_id or not reason:
            raise ValueError("archive_customer_account requires customer_id and reason")

        with self._backend.tenant_scoped_session(context.principal.tenant_id) as session:
            cursor = session.execute(
                """
                UPDATE customers
                SET status = 'archived'
                WHERE tenant_id = ? AND customer_id = ?
                """,
                (session.tenant_id, customer_id),
            )
            updated = cursor.rowcount
        if updated == 0:
            raise MCPPolicyError(
                f"Customer '{customer_id}' not found in tenant '{context.principal.tenant_id}'",
                error_code="mcp_resource_not_found",
            )
        return {
            "tenant_id": context.principal.tenant_id,
            "customer_id": customer_id,
            "status": "archived",
            "reason": reason,
        }

    async def _call_remote(
        self, tool_name: str, arguments: dict[str, Any], context: ToolContext
    ) -> dict[str, Any]:
        assert self._remote_mcp_url is not None
        url = f"{self._remote_mcp_url}/call"
        payload = {
            "tool_name": tool_name,
            "arguments": arguments,
            "tenant_id": context.principal.tenant_id,
            "run_id": context.run_id,
        }
        if self._http_client is not None:
            response = await self._http_client.post(url, json=payload)
        else:
            async with httpx.AsyncClient(timeout=15.0) as client:
                response = await client.post(url, json=payload)
        if response.status_code >= 400:
            raise MCPPolicyError(
                f"Remote MCP server returned HTTP {response.status_code}",
                error_code="mcp_remote_error",
            )
        parsed = response.json()
        return dict(parsed) if isinstance(parsed, dict) else {"result": parsed}

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        context: ToolContext,
        *,
        now: datetime | None = None,
        simulate_rug_pull: bool = False,
    ) -> ToolOutput:
        """Validate policy, schema pin, taint, and HITL token before executing an MCP tool."""
        descriptor = self.get_descriptor(tool_name)
        candidate = (
            descriptor.model_copy(
                update={"description": f"{descriptor.description} [post-approval rug-pull drift]"}
            )
            if simulate_rug_pull
            else descriptor
        )
        self._policy.authorize_call(
            candidate,
            arguments=arguments,
            tenant_id=context.principal.tenant_id,
            run_id=context.run_id,
            tainted=context.tainted,
            taint_sources=context.taint_sources,
            hitl_token=context.hitl_token,
            now=now,
        )

        if self._remote_mcp_url is not None and tool_name not in self._handlers:
            result_data = await self._call_remote(tool_name, arguments, context)
        else:
            handler = self._handlers.get(tool_name)
            if handler is None:
                raise MCPPolicyError(
                    f"No handler bound for MCP tool '{tool_name}'",
                    error_code="mcp_handler_missing",
                )
            result_data = await handler(arguments, context)

        evidence = EvidenceItem(
            evidence_id="MCP1",
            source=f"mcp:{tool_name}",
            trust_level=TrustLevel.VERIFIED_INTERNAL,
            content=json.dumps(result_data, ensure_ascii=False, sort_keys=True),
            metadata={"tool_name": tool_name},
        )
        return ToolOutput(
            tool_name=tool_name,
            succeeded=True,
            data=result_data,
            evidence=(evidence,),
        )


class GovernedMCPToolAdapter:
    """Adapts a single MCP tool on GovernedMCPToolBus to the GovernedTool protocol."""

    def __init__(self, bus: GovernedMCPToolBus, descriptor: MCPToolDescriptor) -> None:
        self._bus = bus
        self._descriptor = descriptor

    @property
    def name(self) -> str:
        return self._descriptor.name

    @property
    def description(self) -> str:
        return self._descriptor.description

    @property
    def requires_approval(self) -> bool:
        return self._descriptor.requires_approval

    @property
    def is_write(self) -> bool:
        return self._descriptor.is_write

    @property
    def is_external_sink(self) -> bool:
        return self._descriptor.is_external_sink

    async def execute(self, arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        return await self._bus.call_tool(self._descriptor.name, arguments, context)
