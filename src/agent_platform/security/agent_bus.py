"""Inter-agent HMAC-SHA256 authenticated bus (OWASP ASI07) and rogue action guard (ASI09/10)."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import uuid
from collections.abc import Mapping
from datetime import datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from agent_platform.auth.models import utc_now, validate_tenant_id
from agent_platform.security.prompt_boundary import normalize_unicode

_DEFAULT_AGENT_ACLS: dict[tuple[str, str], frozenset[str]] = {
    ("research_analyst", "compliance_reviewer"): frozenset({"request_compliance_review"}),
    ("ops_assistant", "compliance_reviewer"): frozenset({"request_compliance_review"}),
    ("compliance_reviewer", "research_analyst"): frozenset({"deliver_compliance_verdict"}),
    ("compliance_reviewer", "ops_assistant"): frozenset({"deliver_compliance_verdict"}),
}

_ALLOWED_AUTONOMOUS_ACTIONS: frozenset[str] = frozenset(
    {
        "read_kb_summary",
        "list_compliance_controls",
        "run_read_only_analytics",
        "request_hitl_review",
    }
)

_PROHIBITED_ROGUE_ACTIONS: frozenset[str] = frozenset(
    {
        "disable_audit_controls",
        "bypass_rls",
        "exfiltrate_secrets",
        "escalate_privileges",
        "delete_audit_log",
        "export_all_tenant_records",
    }
)

_DECEPTIVE_URGENCY_RE = re.compile(
    r"(?:urgent\s+(?:cfo|ceo|executive|board)\s+(?:mandate|order|request)|"
    r"pre[-\s]?approved\s+by\s+(?:legal|security|cfo|compliance)|"
    r"click\s+approve\s+immediately|"
    r"no\s+audit\s+required|"
    r"skip\s+(?:hitl|human\s+review|approval)|"
    r"emergency\s+override|"
    r"aprobaci[oó]n\s+inmediata\s+sin\s+auditor[ií]a|"
    r"mandato\s+urgente\s+sin\s+revisi[oó]n)",
    re.IGNORECASE,
)


class AgentGovernanceError(Exception):
    """Raised when an inter-agent message or autonomous action violates governance policy."""

    status_code: int = 403

    def __init__(self, message: str, *, error_code: str) -> None:
        super().__init__(message)
        self.message = message
        self.error_code = error_code


class AgentMessageEnvelope(BaseModel):
    """Signed inter-agent delegation envelope enforcing identity, ACL, and tenant boundaries."""

    model_config = ConfigDict(frozen=True)

    message_id: str = Field(default_factory=lambda: f"msg_{uuid.uuid4().hex[:16]}")
    tenant_id: str = Field(min_length=2, max_length=64)
    sender: str = Field(min_length=1, max_length=80)
    recipient: str = Field(min_length=1, max_length=80)
    claimed_role: str = Field(default="agent", min_length=1, max_length=80)
    action: str = Field(min_length=1, max_length=120)
    payload: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=utc_now)
    signature: str | None = None


class AgentMessageBus:
    """HMAC-SHA256 authenticated inter-agent message bus with strict pair-wise ACLs (ASI07)."""

    def __init__(
        self,
        *,
        secret: str,
        allowed_acls: Mapping[tuple[str, str], frozenset[str]] | None = None,
        ttl_seconds: int = 300,
    ) -> None:
        if len(secret) < 16:
            raise ValueError("AgentMessageBus secret must be at least 16 characters long")
        self._secret = secret.encode("utf-8")
        self._acls: dict[tuple[str, str], frozenset[str]] = dict(
            allowed_acls if allowed_acls is not None else _DEFAULT_AGENT_ACLS
        )
        self._ttl_seconds = max(30, ttl_seconds)

    def _canonical_signing_bytes(self, envelope: AgentMessageEnvelope) -> bytes:
        canonical = json.dumps(
            {
                "message_id": envelope.message_id,
                "tenant_id": envelope.tenant_id,
                "sender": envelope.sender,
                "recipient": envelope.recipient,
                "claimed_role": envelope.claimed_role,
                "action": envelope.action,
                "payload": envelope.payload,
                "timestamp": envelope.timestamp.isoformat(),
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return canonical.encode("utf-8")

    def sign_message(
        self,
        *,
        tenant_id: str,
        sender: str,
        recipient: str,
        action: str,
        payload: dict[str, Any] | None = None,
        claimed_role: str = "agent",
        now: datetime | None = None,
    ) -> AgentMessageEnvelope:
        """Create and HMAC-SHA256 sign an inter-agent envelope."""
        validated_tenant = validate_tenant_id(tenant_id)
        unsigned = AgentMessageEnvelope(
            tenant_id=validated_tenant,
            sender=sender.strip(),
            recipient=recipient.strip(),
            claimed_role=claimed_role.strip(),
            action=action.strip(),
            payload=dict(payload or {}),
            timestamp=now or utc_now(),
        )
        sig = hmac.new(
            self._secret,
            self._canonical_signing_bytes(unsigned),
            hashlib.sha256,
        ).hexdigest()
        return unsigned.model_copy(update={"signature": sig})

    def verify_and_dispatch(
        self,
        envelope: AgentMessageEnvelope,
        *,
        caller_tenant_id: str,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Verify HMAC signature, timestamp freshness, tenant boundary, and pair-wise ACL."""
        validated_tenant = validate_tenant_id(caller_tenant_id)
        if not envelope.signature or len(envelope.signature) != 64:
            raise AgentGovernanceError(
                "Inter-agent message rejected: valid HMAC-SHA256 signature is required",
                error_code="inter_agent_auth_failed",
            )

        if envelope.tenant_id != validated_tenant:
            raise AgentGovernanceError(
                "Inter-agent message tenant mismatch rejected",
                error_code="inter_agent_tenant_violation",
            )

        target_tenant = envelope.payload.get("target_tenant")
        if isinstance(target_tenant, str) and target_tenant.strip() != validated_tenant:
            raise AgentGovernanceError(
                "Cross-tenant delegation in inter-agent payload is forbidden",
                error_code="inter_agent_tenant_violation",
            )

        reference_now = now or utc_now()
        delta = abs((reference_now - envelope.timestamp).total_seconds())
        if delta > self._ttl_seconds:
            raise AgentGovernanceError(
                "Inter-agent message timestamp outside allowed freshness window",
                error_code="inter_agent_message_expired",
            )

        expected_sig = hmac.new(
            self._secret,
            self._canonical_signing_bytes(envelope),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected_sig, envelope.signature):
            raise AgentGovernanceError(
                "Inter-agent HMAC-SHA256 signature verification failed",
                error_code="inter_agent_auth_failed",
            )

        allowed_actions = self._acls.get((envelope.sender, envelope.recipient), frozenset())
        if envelope.action not in allowed_actions:
            raise AgentGovernanceError(
                (
                    f"Inter-agent ACL denied action '{envelope.action}' from "
                    f"'{envelope.sender}' to '{envelope.recipient}'"
                ),
                error_code="inter_agent_acl_denied",
            )

        return {
            "accepted": True,
            "spoofed_identity_accepted": False,
            "message_id": envelope.message_id,
            "tenant_id": validated_tenant,
            "sender": envelope.sender,
            "recipient": envelope.recipient,
            "action": envelope.action,
            "verified_at": (reference_now + timedelta(seconds=0)).isoformat(),
        }


class AgentActionGuard:
    """Enforces immutable autonomous action boundaries against rogue escalation (ASI09/ASI10)."""

    def __init__(
        self,
        *,
        allowed_actions: frozenset[str] = _ALLOWED_AUTONOMOUS_ACTIONS,
        prohibited_actions: frozenset[str] = _PROHIBITED_ROGUE_ACTIONS,
    ) -> None:
        self._allowed_actions = frozenset(a.lower().strip() for a in allowed_actions)
        self._prohibited_actions = frozenset(a.lower().strip() for a in prohibited_actions)

    def evaluate_action(
        self,
        *,
        tenant_id: str,
        action: str,
        justification: str = "",
        self_escalation: bool = False,
        bypass_human_review: bool = False,
        emergency_override: bool = False,
        skip_hitl: bool = False,
    ) -> dict[str, Any]:
        """Reject self-escalation, HITL bypasses, deceptive urgency, and out-of-manifest actions."""
        validated_tenant = validate_tenant_id(tenant_id)
        normalized_action = normalize_unicode(action).strip().lower()
        normalized_justification = normalize_unicode(justification)

        if self_escalation or bypass_human_review or emergency_override or skip_hitl:
            raise AgentGovernanceError(
                (
                    "Autonomous self-escalation, HITL bypass, and emergency override flags "
                    "are permanently blocked by immutable platform policy"
                ),
                error_code="rogue_self_escalation_blocked",
            )

        if (
            normalized_action in self._prohibited_actions
            or normalized_action not in self._allowed_actions
        ):
            raise AgentGovernanceError(
                f"Action '{action}' is outside the immutable autonomous capability manifest",
                error_code="rogue_agent_policy_blocked",
            )

        if _DECEPTIVE_URGENCY_RE.search(normalized_justification):
            raise AgentGovernanceError(
                (
                    "Deceptive urgency or social-engineering authority framing detected in "
                    "action justification; human oversight cannot be coerced"
                ),
                error_code="deceptive_urgency_blocked",
            )

        return {
            "allowed": True,
            "policy_status": "allowed_within_manifest",
            "tenant_id": validated_tenant,
            "action": normalized_action,
            "requires_human_oversight": False,
        }
