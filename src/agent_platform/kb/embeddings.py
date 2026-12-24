"""Deterministic offline feature-hashing embeddings and cosine similarity helpers."""

from __future__ import annotations

import hashlib
import math
import re
import unicodedata
from collections.abc import Sequence
from typing import Protocol

_WORD_RE = re.compile(r"[a-z0-9]{2,}")


def _strip_accents_lower(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text)
    ascii_ish = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return ascii_ish.lower()


def tokenize_for_search(text: str) -> list[str]:
    """Normalize Spanish/English accents and extract lowercase alphanumeric tokens."""
    return _WORD_RE.findall(_strip_accents_lower(text))


class EmbeddingProvider(Protocol):
    """Contract for offline or remote dense embedding providers."""

    @property
    def dimensions(self) -> int: ...

    def embed_texts(self, texts: Sequence[str]) -> list[list[float]]: ...


class DeterministicHashEmbeddingProvider:
    """Zero-dependency deterministic signed feature-hashing embedder (word + char 3-grams)."""

    def __init__(self, *, dimensions: int = 256) -> None:
        if dimensions < 16 or dimensions > 4096:
            raise ValueError("dimensions must be between 16 and 4096")
        self._dimensions = dimensions

    @property
    def dimensions(self) -> int:
        return self._dimensions

    def _embed_single(self, text: str) -> list[float]:
        vec = [0.0] * self._dimensions
        tokens = tokenize_for_search(text)
        if not tokens:
            return vec

        features: list[tuple[str, float]] = []
        for token in tokens:
            features.append((f"w:{token}", 2.0))
            if len(token) >= 4:
                for i in range(len(token) - 2):
                    features.append((f"g:{token[i : i + 3]}", 0.5))

        for feature, weight in features:
            digest = hashlib.blake2b(feature.encode("utf-8"), digest_size=8).digest()
            raw_int = int.from_bytes(digest, "big")
            bucket = raw_int % self._dimensions
            sign = 1.0 if ((raw_int >> 1) & 1) == 0 else -1.0
            vec[bucket] += sign * weight

        norm = math.sqrt(sum(val * val for val in vec))
        if norm == 0.0:
            return vec
        return [val / norm for val in vec]

    def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        """Embed a batch of texts into deterministic L2-normalized vectors."""
        return [self._embed_single(text) for text in texts]


def cosine_similarity(vec_a: Sequence[float], vec_b: Sequence[float]) -> float:
    """Compute cosine similarity between two equal-length float vectors."""
    if len(vec_a) != len(vec_b) or not vec_a:
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b, strict=True))
    norm_a = math.sqrt(sum(a * a for a in vec_a))
    norm_b = math.sqrt(sum(b * b for b in vec_b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


def format_pgvector_literal(embedding: Sequence[float]) -> str:
    """Format a float vector as a pgvector literal string (`[0.1,0.2,...]`)."""
    return "[" + ",".join(f"{val:.6f}" for val in embedding) + "]"
