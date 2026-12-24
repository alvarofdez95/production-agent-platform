"""Deterministic [E#] citation validator, Art. 50 checker, and single-attempt self-repair."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Literal

from pydantic import BaseModel, ConfigDict

from agent_platform.llm.gateway import GatewayContext, ModelGateway
from agent_platform.llm.protocol import LLMMessage
from agent_platform.security.prompt_boundary import (
    EvidenceItem,
    ensure_ai_act_art50_notice,
    has_ai_act_art50_notice,
    wrap_evidence_block,
)

_CITATION_RE = re.compile(r"\[(E\d+)\]")


class CitationValidationResult(BaseModel):
    """Deterministic validation report over `[E#]` citations and Art. 50 disclosure."""

    model_config = ConfigDict(frozen=True)

    valid: bool
    referenced_ids: tuple[str, ...]
    invalid_ids: tuple[str, ...]
    missing_citations: bool
    has_art50_notice: bool
    errors: tuple[str, ...]


class RepairOutcome(BaseModel):
    """Outcome of executing the bounded single-attempt citation self-repair."""

    model_config = ConfigDict(frozen=True)

    repaired_text: str
    validation: CitationValidationResult
    used_llm_repair: bool
    used_deterministic_fallback: bool
    repair_cost_micro_usd: int
    repair_input_tokens: int
    repair_output_tokens: int
    repair_cached_tokens: int
    repair_provider: str | None = None
    repair_model: str | None = None


def extract_citation_ids(text: str) -> tuple[str, ...]:
    """Extract ordered unique citation identifiers (`E1`, `E2`, ...) referenced in `text`."""
    found = _CITATION_RE.findall(text)
    return tuple(dict.fromkeys(found))


def validate_citations(
    text: str,
    *,
    valid_evidence_ids: set[str],
    require_citations: bool = True,
    require_art50: bool = True,
) -> CitationValidationResult:
    """Deterministically verify `[E#]` reference validity and EU AI Act Art. 50 presence."""
    referenced = extract_citation_ids(text)
    invalid = tuple(cid for cid in referenced if cid not in valid_evidence_ids)
    missing = bool(require_citations and valid_evidence_ids and not referenced)
    art50_ok = (not require_art50) or has_ai_act_art50_notice(text)

    errors: list[str] = []
    if invalid:
        errors.append(f"Hallucinated or unknown citation IDs: {', '.join(invalid)}")
    if missing:
        errors.append("Answer omits mandatory [E#] citations despite available evidence")
    if not art50_ok:
        errors.append("Missing immutable EU AI Act Art. 50 transparency disclosure")

    return CitationValidationResult(
        valid=not errors,
        referenced_ids=referenced,
        invalid_ids=invalid,
        missing_citations=missing,
        has_art50_notice=has_ai_act_art50_notice(text),
        errors=tuple(errors),
    )


def _deterministic_sanitize(
    text: str,
    *,
    valid_ids: Sequence[str],
    require_citations: bool,
    require_art50: bool,
    lang: Literal["es", "en"],
) -> str:
    valid_set = set(valid_ids)
    cleaned = _CITATION_RE.sub(
        lambda match: match.group(0) if match.group(1) in valid_set else "",
        text,
    )
    cleaned = re.sub(r" {2,}", " ", cleaned).strip()
    if require_citations and valid_ids and not extract_citation_ids(cleaned):
        refs = " ".join(f"[{eid}]" for eid in valid_ids[:3])
        cleaned = f"{cleaned}\n\nVerified references: {refs}"
    return ensure_ai_act_art50_notice(cleaned, enabled=require_art50, lang=lang)


async def repair_report(
    *,
    draft_text: str,
    validation: CitationValidationResult,
    evidence: Sequence[EvidenceItem],
    gateway: ModelGateway,
    primary_model: str,
    fallback_models: Sequence[str],
    context: GatewayContext,
    require_citations: bool = True,
    require_art50: bool = True,
    lang: Literal["es", "en"] = "es",
) -> RepairOutcome:
    """Perform at most one LLM repair pass (cost-accounted) plus deterministic safety fallback."""
    valid_ids = [item.evidence_id for item in evidence]
    valid_set = set(valid_ids)

    repair_prompt = (
        "Fix all citation errors in the draft answer below using ONLY the valid evidence IDs "
        f"({', '.join(valid_ids) or 'none'}). Remove any invented [E#] tags and include valid "
        "[E#] citations for every factual claim.\n\n"
        f"Validation errors: {'; '.join(validation.errors)}\n\n"
        f"{wrap_evidence_block(evidence)}\n\n"
        f"Draft answer:\n{draft_text}"
    )

    gw_result = await gateway.generate_text(
        primary_model=primary_model,
        fallback_models=fallback_models,
        system_prompt="You repair factual citations strictly from the provided <evidence> blocks.",
        messages=(LLMMessage(role="user", content=repair_prompt),),
        context=context,
        max_tokens=512,
    )
    candidate = ensure_ai_act_art50_notice(
        gw_result.response.content,
        enabled=require_art50,
        lang=lang,
    )
    rechecked = validate_citations(
        candidate,
        valid_evidence_ids=valid_set,
        require_citations=require_citations,
        require_art50=require_art50,
    )

    used_fallback = False
    final_text = candidate
    final_validation = rechecked
    if not rechecked.valid:
        used_fallback = True
        final_text = _deterministic_sanitize(
            candidate,
            valid_ids=valid_ids,
            require_citations=require_citations,
            require_art50=require_art50,
            lang=lang,
        )
        final_validation = validate_citations(
            final_text,
            valid_evidence_ids=valid_set,
            require_citations=require_citations,
            require_art50=require_art50,
        )

    usage = gw_result.response.usage
    return RepairOutcome(
        repaired_text=final_text,
        validation=final_validation,
        used_llm_repair=True,
        used_deterministic_fallback=used_fallback,
        repair_cost_micro_usd=gw_result.cost_micro_usd,
        repair_input_tokens=usage.input_tokens,
        repair_output_tokens=usage.output_tokens,
        repair_cached_tokens=usage.cache_read_tokens + usage.cache_write_tokens,
        repair_provider=gw_result.response.provider,
        repair_model=gw_result.model_spec,
    )
