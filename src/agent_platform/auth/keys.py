"""Platform API key issuance, SHA-256 peppered hashing, and constant-time verification."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from datetime import datetime
from typing import Literal

from agent_platform.auth.models import (
    APIKeyRecord,
    IssuedAPIKey,
    ParsedAPIKey,
    Role,
    utc_now,
    validate_tenant_id,
)

API_KEY_MODES: tuple[Literal["live", "test"], ...] = ("live", "test")
_KEY_ID_PATTERN = re.compile(r"^[0-9a-f]{12}$")
_SECRET_PATTERN = re.compile(r"^[0-9a-f]{48}$")


def hash_api_key(raw_key: str, *, pepper: str) -> str:
    """Compute a keyed SHA-256 hex digest using the server-side pepper."""
    if not pepper:
        raise ValueError("pepper must be non-empty")
    return hmac.new(
        pepper.encode("utf-8"),
        raw_key.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def parse_api_key(raw_key: str) -> ParsedAPIKey | None:
    """Parse `pap_<mode>_<key_id>_<secret>` without exposing the secret portion."""
    parts = raw_key.strip().split("_")
    if len(parts) != 4:
        return None
    root, mode, key_id, secret = parts
    if root != "pap" or mode not in API_KEY_MODES:
        return None
    if not _KEY_ID_PATTERN.match(key_id) or not _SECRET_PATTERN.match(secret):
        return None
    typed_mode: Literal["live", "test"] = "live" if mode == "live" else "test"
    return ParsedAPIKey(mode=typed_mode, key_id=key_id, prefix=f"pap_{typed_mode}_{key_id}")


def generate_api_key(
    *,
    tenant_id: str,
    name: str,
    role: Role,
    pepper: str,
    mode: Literal["live", "test"] = "live",
    expires_at: datetime | None = None,
    created_at: datetime | None = None,
) -> IssuedAPIKey:
    """Generate a fresh API key and return both the hashed record and one-time plaintext."""
    normalized_tenant = validate_tenant_id(tenant_id)
    key_id = secrets.token_hex(6)
    secret = secrets.token_hex(24)
    prefix = f"pap_{mode}_{key_id}"
    plaintext = f"{prefix}_{secret}"
    record = APIKeyRecord(
        key_id=key_id,
        tenant_id=normalized_tenant,
        name=name.strip() or f"{normalized_tenant}-{role.value}",
        role=role,
        prefix=prefix,
        key_hash=hash_api_key(plaintext, pepper=pepper),
        created_at=created_at or utc_now(),
        expires_at=expires_at,
    )
    return IssuedAPIKey(record=record, plaintext_key=plaintext)


def verify_api_key(
    raw_key: str,
    record: APIKeyRecord,
    *,
    pepper: str,
    now: datetime | None = None,
) -> bool:
    """Verify a raw API key against a stored record in constant time."""
    parsed = parse_api_key(raw_key)
    if parsed is None or parsed.key_id != record.key_id:
        return False
    if not record.is_active(now=now):
        return False
    computed_hash = hash_api_key(raw_key.strip(), pepper=pepper)
    return hmac.compare_digest(computed_hash, record.key_hash)
