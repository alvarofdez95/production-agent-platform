"""Spanish and European PII detector with modulo-23 DNI/NIE, mod-97 IBAN, and pseudonymization."""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

_DNI_CONTROL_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"
_NIE_PREFIX_MAP = {"X": "0", "Y": "1", "Z": "2"}

_EU_IBAN_LENGTHS: dict[str, int] = {
    "AT": 20,
    "BE": 16,
    "DE": 22,
    "ES": 24,
    "FI": 18,
    "FR": 27,
    "IE": 22,
    "IT": 27,
    "NL": 18,
    "PL": 28,
    "PT": 25,
    "SE": 24,
}

_IBAN_PATTERN = re.compile(
    r"\b([A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]){11,30})\b",
    re.IGNORECASE,
)
_EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
)
_NIE_PATTERN = re.compile(
    r"\b([XYZ])[-\s]?(\d{7})[-\s]?([A-Z])\b",
    re.IGNORECASE,
)
_DNI_PATTERN = re.compile(
    r"\b(\d{8})[-\s]?([A-Z])\b",
    re.IGNORECASE,
)
_PHONE_PATTERN = re.compile(
    r"(?:(?<!\w)\+(?:34|33|49|39|351|44|31|32)[\s.-]?(?:\d[\s.-]?){8,11}\b)"
    r"|(?:\b[6789]\d{2}[\s.-]?\d{3}[\s.-]?\d{3}\b)"
)


def is_valid_spanish_dni(candidate: str) -> bool:
    """Validate Spanish DNI checksum using official modulo-23 control letter."""
    cleaned = re.sub(r"[-\s]", "", candidate.strip().upper())
    if len(cleaned) != 9 or not cleaned[:8].isdigit() or not cleaned[8].isalpha():
        return False
    expected = _DNI_CONTROL_LETTERS[int(cleaned[:8]) % 23]
    return cleaned[8] == expected


def is_valid_spanish_nie(candidate: str) -> bool:
    """Validate Spanish NIE checksum mapping X/Y/Z to 0/1/2 modulo 23."""
    cleaned = re.sub(r"[-\s]", "", candidate.strip().upper())
    if len(cleaned) != 9 or cleaned[0] not in _NIE_PREFIX_MAP:
        return False
    if not cleaned[1:8].isdigit() or not cleaned[8].isalpha():
        return False
    numeric = int(_NIE_PREFIX_MAP[cleaned[0]] + cleaned[1:8])
    expected = _DNI_CONTROL_LETTERS[numeric % 23]
    return cleaned[8] == expected


def is_valid_eu_iban(candidate: str) -> bool:
    """Validate EU IBAN structure, country length, and ISO 13616 mod-97 checksum."""
    cleaned = re.sub(r"[-\s]", "", candidate.strip().upper())
    if len(cleaned) < 15 or not cleaned.isalnum():
        return False
    country = cleaned[:2]
    expected_len = _EU_IBAN_LENGTHS.get(country)
    if expected_len is None or len(cleaned) != expected_len:
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    expanded = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    return int(expanded) % 97 == 1


class PIIMatch(BaseModel):
    """Validated PII span identified in text."""

    model_config = ConfigDict(frozen=True)

    entity_type: Literal["DNI", "NIE", "IBAN", "EMAIL", "PHONE"]
    start: int
    end: int
    canonical_value: str


class PIIRedactionResult(BaseModel):
    """Outcome of masking or pseudonymizing PII in a text payload."""

    model_config = ConfigDict(frozen=True)

    redacted_text: str
    findings_count: int
    counts_by_type: dict[str, int] = Field(default_factory=dict)
    mode: Literal["mask", "pseudonymize"] = "mask"


class PIIRedactor:
    """Configurable PII redactor supporting masking and tenant-scoped pseudonymization."""

    def __init__(self, *, pseudonym_secret: str = "") -> None:
        self._pseudonym_secret = pseudonym_secret

    def detect(self, text: str) -> list[PIIMatch]:
        """Detect validated non-overlapping Spanish/EU PII spans."""
        candidates: list[PIIMatch] = []

        for match in _IBAN_PATTERN.finditer(text):
            raw = match.group(1)
            if is_valid_eu_iban(raw):
                canonical = re.sub(r"[-\s]", "", raw.upper())
                candidates.append(
                    PIIMatch(
                        entity_type="IBAN",
                        start=match.start(1),
                        end=match.end(1),
                        canonical_value=canonical,
                    )
                )

        for match in _EMAIL_PATTERN.finditer(text):
            candidates.append(
                PIIMatch(
                    entity_type="EMAIL",
                    start=match.start(),
                    end=match.end(),
                    canonical_value=match.group(0).lower(),
                )
            )

        for match in _NIE_PATTERN.finditer(text):
            raw = match.group(0)
            if is_valid_spanish_nie(raw):
                canonical = re.sub(r"[-\s]", "", raw.upper())
                candidates.append(
                    PIIMatch(
                        entity_type="NIE",
                        start=match.start(),
                        end=match.end(),
                        canonical_value=canonical,
                    )
                )

        for match in _DNI_PATTERN.finditer(text):
            raw = match.group(0)
            if is_valid_spanish_dni(raw):
                canonical = re.sub(r"[-\s]", "", raw.upper())
                candidates.append(
                    PIIMatch(
                        entity_type="DNI",
                        start=match.start(),
                        end=match.end(),
                        canonical_value=canonical,
                    )
                )

        for match in _PHONE_PATTERN.finditer(text):
            canonical = re.sub(r"[\s.-]", "", match.group(0))
            candidates.append(
                PIIMatch(
                    entity_type="PHONE",
                    start=match.start(),
                    end=match.end(),
                    canonical_value=canonical,
                )
            )

        # Resolve overlaps deterministically: earliest start first, then longest span.
        candidates.sort(key=lambda item: (item.start, -(item.end - item.start)))
        selected: list[PIIMatch] = []
        last_end = -1
        for item in candidates:
            if item.start >= last_end:
                selected.append(item)
                last_end = item.end
        return selected

    def _replacement_for(
        self,
        match: PIIMatch,
        *,
        mode: Literal["mask", "pseudonymize"],
        tenant_id: str | None,
    ) -> str:
        if mode == "mask":
            return f"[REDACTED_{match.entity_type}]"
        if not self._pseudonym_secret:
            raise ValueError("pseudonym_secret is required for pseudonymize mode")
        if not tenant_id:
            raise ValueError("tenant_id is required for pseudonymize mode")
        digest = hmac.new(
            self._pseudonym_secret.encode("utf-8"),
            f"{tenant_id}:{match.entity_type}:{match.canonical_value}".encode(),
            hashlib.sha256,
        ).hexdigest()[:12]
        return f"[PSEUDO_{match.entity_type}_{digest}]"

    def redact(
        self,
        text: str,
        *,
        mode: Literal["mask", "pseudonymize"] = "mask",
        tenant_id: str | None = None,
    ) -> PIIRedactionResult:
        """Mask or deterministically pseudonymize all validated PII entities in `text`."""
        matches = self.detect(text)
        if not matches:
            return PIIRedactionResult(
                redacted_text=text,
                findings_count=0,
                counts_by_type={},
                mode=mode,
            )

        parts: list[str] = []
        counts: dict[str, int] = {}
        cursor = 0
        for item in matches:
            parts.append(text[cursor : item.start])
            parts.append(self._replacement_for(item, mode=mode, tenant_id=tenant_id))
            counts[item.entity_type] = counts.get(item.entity_type, 0) + 1
            cursor = item.end
        parts.append(text[cursor:])

        return PIIRedactionResult(
            redacted_text="".join(parts),
            findings_count=len(matches),
            counts_by_type=counts,
            mode=mode,
        )
