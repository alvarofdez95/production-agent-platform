"""Production security controls: PII redaction, prompt boundaries, SQLGuard, MCP policy, HITL."""

from __future__ import annotations

from agent_platform.security.hitl import (
    HITLApprovalToken,
    HITLArgumentMismatchError,
    HITLExpiredError,
    HITLInvalidSignatureError,
    HITLSecurityError,
    HITLTokenReusedError,
    HITLTokenSigner,
    arguments_sha256,
    canonicalize_arguments,
)
from agent_platform.security.mcp_policy import (
    MCPPolicyError,
    MCPToolDescriptor,
    MCPToolPolicy,
    TaintGuard,
    compute_tool_schema_hash,
)
from agent_platform.security.pii import (
    PIIMatch,
    PIIRedactionResult,
    PIIRedactor,
    is_valid_eu_iban,
    is_valid_spanish_dni,
    is_valid_spanish_nie,
)
from agent_platform.security.prompt_boundary import (
    AI_ACT_ART50_NOTICE_EN,
    AI_ACT_ART50_NOTICE_ES,
    EvidenceItem,
    TrustLevel,
    detect_prompt_injection,
    ensure_ai_act_art50_notice,
    escape_evidence_delimiters,
    has_ai_act_art50_notice,
    normalize_unicode,
    wrap_evidence_block,
)
from agent_platform.security.sql_guard import (
    DEFAULT_ALLOWED_TABLES,
    SQLGuard,
    SQLSecurityError,
    ValidatedSQL,
)

__all__ = [
    "AI_ACT_ART50_NOTICE_EN",
    "AI_ACT_ART50_NOTICE_ES",
    "DEFAULT_ALLOWED_TABLES",
    "EvidenceItem",
    "HITLApprovalToken",
    "HITLArgumentMismatchError",
    "HITLExpiredError",
    "HITLInvalidSignatureError",
    "HITLSecurityError",
    "HITLTokenReusedError",
    "HITLTokenSigner",
    "MCPPolicyError",
    "MCPToolDescriptor",
    "MCPToolPolicy",
    "PIIMatch",
    "PIIRedactionResult",
    "PIIRedactor",
    "SQLGuard",
    "SQLSecurityError",
    "TaintGuard",
    "TrustLevel",
    "ValidatedSQL",
    "arguments_sha256",
    "canonicalize_arguments",
    "compute_tool_schema_hash",
    "detect_prompt_injection",
    "ensure_ai_act_art50_notice",
    "escape_evidence_delimiters",
    "has_ai_act_art50_notice",
    "is_valid_eu_iban",
    "is_valid_spanish_dni",
    "is_valid_spanish_nie",
    "normalize_unicode",
    "wrap_evidence_block",
]
