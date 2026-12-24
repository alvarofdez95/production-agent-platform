"""Dependency-free HS256 JWT issuance and strict validation."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from agent_platform.auth.models import (
    ROLE_DEFAULT_SCOPES,
    Principal,
    Role,
    utc_now,
    validate_tenant_id,
)


class JWTError(ValueError):
    """Base error for JWT parsing or verification failures."""

    code: str = "jwt_invalid"


class JWTInvalidTokenError(JWTError):
    """Raised when token structure, encoding, header, or claims are malformed."""

    code: str = "jwt_malformed"


class JWTInvalidSignatureError(JWTError):
    """Raised when the HS256 signature does not match."""

    code: str = "jwt_invalid_signature"


class JWTExpiredError(JWTError):
    """Raised when the token expiration (`exp`) has elapsed."""

    code: str = "jwt_expired"


class JWTClaims(BaseModel):
    """Validated claims carried inside a platform JWT."""

    model_config = ConfigDict(frozen=True)

    sub: str = Field(min_length=1, max_length=128)
    tenant_id: str
    role: Role
    scopes: tuple[str, ...]
    iss: str
    aud: str
    iat: int
    exp: int
    jti: str
    budget_tier: str = "standard"


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode((segment + padding).encode("ascii"))
    except Exception as exc:
        raise JWTInvalidTokenError("Invalid base64url segment in JWT") from exc


def _sign_hs256(signing_input: bytes, secret: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return _b64url_encode(digest)


def issue_jwt(
    *,
    subject_id: str,
    tenant_id: str,
    role: Role,
    secret: str,
    issuer: str,
    audience: str,
    ttl_seconds: int = 3600,
    scopes: frozenset[str] | None = None,
    budget_tier: str = "standard",
    now: datetime | None = None,
) -> str:
    """Issue a compact HS256 JWT bound to a tenant, subject, and role."""
    if not secret:
        raise ValueError("JWT secret must be non-empty")
    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be positive")
    normalized_tenant = validate_tenant_id(tenant_id)
    issued_at = int((now or utc_now()).timestamp())
    effective_scopes = sorted(scopes if scopes is not None else ROLE_DEFAULT_SCOPES[role])

    header = {"alg": "HS256", "typ": "JWT"}
    payload: dict[str, Any] = {
        "sub": subject_id,
        "tenant_id": normalized_tenant,
        "role": role.value,
        "scopes": effective_scopes,
        "iss": issuer,
        "aud": audience,
        "iat": issued_at,
        "exp": issued_at + ttl_seconds,
        "jti": secrets.token_hex(12),
        "budget_tier": budget_tier,
    }

    header_segment = _b64url_encode(
        json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    payload_segment = _b64url_encode(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    signing_input = f"{header_segment}.{payload_segment}".encode("ascii")
    signature_segment = _sign_hs256(signing_input, secret)
    return f"{header_segment}.{payload_segment}.{signature_segment}"


def verify_jwt(
    token: str,
    *,
    secret: str,
    issuer: str,
    audience: str,
    now: datetime | None = None,
) -> JWTClaims:
    """Verify HS256 signature, algorithm header, issuer, audience, and expiry."""
    parts = token.strip().split(".")
    if len(parts) != 3 or any(not part for part in parts):
        raise JWTInvalidTokenError("JWT must have exactly three non-empty segments")

    header_segment, payload_segment, signature_segment = parts
    try:
        header = json.loads(_b64url_decode(header_segment).decode("utf-8"))
    except JWTError:
        raise
    except Exception as exc:
        raise JWTInvalidTokenError("Malformed JWT header JSON") from exc

    if not isinstance(header, dict) or header.get("alg") != "HS256" or header.get("typ") != "JWT":
        raise JWTInvalidTokenError("Unsupported JWT algorithm or header")

    signing_input = f"{header_segment}.{payload_segment}".encode("ascii")
    expected_signature = _sign_hs256(signing_input, secret)
    if not hmac.compare_digest(signature_segment, expected_signature):
        raise JWTInvalidSignatureError("JWT signature verification failed")

    try:
        payload = json.loads(_b64url_decode(payload_segment).decode("utf-8"))
    except Exception as exc:
        raise JWTInvalidTokenError("Malformed JWT payload JSON") from exc

    if not isinstance(payload, dict):
        raise JWTInvalidTokenError("JWT payload must be a JSON object")

    current_ts = int((now or utc_now()).timestamp())
    exp = payload.get("exp")
    if not isinstance(exp, int):
        raise JWTInvalidTokenError("JWT missing integer exp claim")
    if current_ts >= exp:
        raise JWTExpiredError("JWT has expired")

    nbf = payload.get("nbf")
    if nbf is not None and (not isinstance(nbf, int) or current_ts < nbf):
        raise JWTInvalidTokenError("JWT is not yet valid")

    if payload.get("iss") != issuer:
        raise JWTInvalidTokenError("JWT issuer mismatch")
    if payload.get("aud") != audience:
        raise JWTInvalidTokenError("JWT audience mismatch")

    try:
        tenant_id = validate_tenant_id(str(payload.get("tenant_id", "")))
        role = Role(str(payload.get("role", "")))
        raw_scopes = payload.get("scopes")
        if not isinstance(raw_scopes, list) or not all(isinstance(s, str) for s in raw_scopes):
            raise ValueError("scopes must be a list of strings")
        return JWTClaims(
            sub=str(payload["sub"]),
            tenant_id=tenant_id,
            role=role,
            scopes=tuple(raw_scopes),
            iss=str(payload["iss"]),
            aud=str(payload["aud"]),
            iat=int(payload["iat"]),
            exp=exp,
            jti=str(payload["jti"]),
            budget_tier=str(payload.get("budget_tier", "standard")),
        )
    except Exception as exc:
        raise JWTInvalidTokenError(f"Invalid JWT claims: {exc}") from exc


def claims_to_principal(claims: JWTClaims) -> Principal:
    """Convert validated JWT claims into an immutable runtime Principal."""
    return Principal(
        tenant_id=claims.tenant_id,
        subject_id=claims.sub,
        role=claims.role,
        scopes=frozenset(claims.scopes),
        auth_method="jwt",
        budget_tier=claims.budget_tier,
    )
