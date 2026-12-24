"""Single-use HMAC-SHA256 signing and verification for Human-in-the-Loop (HITL) approvals."""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
from datetime import datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict

from agent_platform.auth.models import utc_now, validate_tenant_id


class HITLSecurityError(Exception):
    """Base error raised when an HITL approval token is invalid, expired, or reused."""

    status_code: int = 403
    error_code: str = "hitl_approval_invalid"

    def __init__(self, message: str, *, error_code: str = "hitl_approval_invalid") -> None:
        super().__init__(message)
        self.message = message
        self.error_code = error_code


class HITLInvalidSignatureError(HITLSecurityError):
    """Raised when the HMAC signature or scope fields do not match."""

    def __init__(self, message: str = "Invalid HITL HMAC approval signature") -> None:
        super().__init__(message, error_code="hitl_invalid_signature")


class HITLArgumentMismatchError(HITLSecurityError):
    """Raised when tool arguments differ from the approved canonical digest."""

    def __init__(self, message: str = "HITL approval arguments digest mismatch") -> None:
        super().__init__(message, error_code="hitl_argument_mismatch")


class HITLExpiredError(HITLSecurityError):
    """Raised when an HITL approval token has expired."""

    def __init__(self, message: str = "HITL approval token has expired") -> None:
        super().__init__(message, error_code="hitl_approval_expired")


class HITLTokenReusedError(HITLSecurityError):
    """Raised when a single-use HITL approval token is replayed."""

    def __init__(self, message: str = "HITL approval token has already been consumed") -> None:
        super().__init__(message, error_code="hitl_token_reused")


def canonicalize_arguments(arguments: dict[str, Any]) -> str:
    """Serialize tool arguments canonically so key ordering cannot alter signatures."""
    return json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def arguments_sha256(arguments: dict[str, Any]) -> str:
    """Return the SHA-256 hex digest of canonicalized tool arguments."""
    return hashlib.sha256(canonicalize_arguments(arguments).encode("utf-8")).hexdigest()


class HITLApprovalToken(BaseModel):
    """Cryptographically bound single-use approval token for a high-impact tool call."""

    model_config = ConfigDict(frozen=True)

    approval_id: str
    run_id: str
    tenant_id: str
    tool_name: str
    args_sha256: str
    expires_at: datetime
    signature: str


class HITLTokenSigner:
    """Issues and verifies single-use HMAC-SHA256 HITL approval tokens."""

    def __init__(self, *, secret: str, default_ttl_seconds: int = 900) -> None:
        if not secret.strip():
            raise ValueError("HITL HMAC secret must be non-empty")
        if default_ttl_seconds <= 0:
            raise ValueError("default_ttl_seconds must be positive")
        self._secret = secret
        self._default_ttl_seconds = default_ttl_seconds
        self._consumed_approvals: set[str] = set()
        self._lock = threading.Lock()

    def _compute_signature(
        self,
        *,
        approval_id: str,
        run_id: str,
        tenant_id: str,
        tool_name: str,
        args_hash: str,
        expires_epoch: int,
    ) -> str:
        message = f"v1|{approval_id}|{run_id}|{tenant_id}|{tool_name}|{args_hash}|{expires_epoch}"
        return hmac.new(
            self._secret.encode("utf-8"),
            message.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def sign(
        self,
        *,
        approval_id: str,
        run_id: str,
        tenant_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        ttl_seconds: int | None = None,
        now: datetime | None = None,
    ) -> HITLApprovalToken:
        """Issue an HMAC-SHA256 token bound to exact approval, run, tenant, tool, and arguments."""
        validated_tenant = validate_tenant_id(tenant_id)
        current = now or utc_now()
        ttl = ttl_seconds if ttl_seconds is not None else self._default_ttl_seconds
        if ttl <= 0:
            raise ValueError("ttl_seconds must be positive")
        expires_at = current + timedelta(seconds=ttl)
        args_hash = arguments_sha256(arguments)
        signature = self._compute_signature(
            approval_id=approval_id,
            run_id=run_id,
            tenant_id=validated_tenant,
            tool_name=tool_name,
            args_hash=args_hash,
            expires_epoch=int(expires_at.timestamp()),
        )
        return HITLApprovalToken(
            approval_id=approval_id,
            run_id=run_id,
            tenant_id=validated_tenant,
            tool_name=tool_name,
            args_sha256=args_hash,
            expires_at=expires_at,
            signature=signature,
        )

    def verify_and_consume(
        self,
        token: HITLApprovalToken,
        *,
        expected_run_id: str,
        expected_tenant_id: str,
        expected_tool_name: str,
        arguments: dict[str, Any],
        now: datetime | None = None,
    ) -> None:
        """Verify HMAC signature, scope, argument digest, expiry, and single-use consumption."""
        current = now or utc_now()
        validated_tenant = validate_tenant_id(expected_tenant_id)

        if current >= token.expires_at:
            raise HITLExpiredError()

        if (
            token.run_id != expected_run_id
            or token.tenant_id != validated_tenant
            or token.tool_name != expected_tool_name
        ):
            raise HITLInvalidSignatureError("HITL approval token scope does not match invocation")

        actual_args_hash = arguments_sha256(arguments)
        if not hmac.compare_digest(token.args_sha256, actual_args_hash):
            raise HITLArgumentMismatchError()

        expected_sig = self._compute_signature(
            approval_id=token.approval_id,
            run_id=expected_run_id,
            tenant_id=validated_tenant,
            tool_name=expected_tool_name,
            args_hash=actual_args_hash,
            expires_epoch=int(token.expires_at.timestamp()),
        )
        if not hmac.compare_digest(token.signature, expected_sig):
            raise HITLInvalidSignatureError()

        with self._lock:
            if token.approval_id in self._consumed_approvals:
                raise HITLTokenReusedError()
            self._consumed_approvals.add(token.approval_id)
