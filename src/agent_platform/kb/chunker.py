"""Heading-aware Markdown chunker with controlled character overlap."""

from __future__ import annotations

import re

from pydantic import BaseModel, ConfigDict

_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")


class ChunkSlice(BaseModel):
    """Single structural slice produced from a document."""

    model_config = ConfigDict(frozen=True)

    chunk_index: int
    heading: str
    content: str


class MarkdownHeadingChunker:
    """Splits Markdown/text documents by heading hierarchy with bounded overlap."""

    def __init__(self, *, max_chars: int = 700, overlap_chars: int = 80) -> None:
        if max_chars < 50:
            raise ValueError("max_chars must be at least 50")
        if overlap_chars < 0 or overlap_chars >= max_chars:
            raise ValueError("overlap_chars must satisfy 0 <= overlap_chars < max_chars")
        self._max_chars = max_chars
        self._overlap_chars = overlap_chars

    def _split_long_section(self, text: str) -> list[str]:
        cleaned = text.strip()
        if not cleaned:
            return []
        if len(cleaned) <= self._max_chars:
            return [cleaned]

        pieces: list[str] = []
        start = 0
        total = len(cleaned)
        while start < total:
            end = min(total, start + self._max_chars)
            if end < total:
                # Prefer paragraph or whitespace boundary to avoid cutting words
                split_at = cleaned.rfind("\n\n", start + self._max_chars // 2, end)
                if split_at == -1:
                    split_at = cleaned.rfind(" ", start + self._max_chars // 2, end)
                if split_at > start:
                    end = split_at
            chunk_text = cleaned[start:end].strip()
            if chunk_text:
                pieces.append(chunk_text)
            if end >= total:
                break
            next_start = max(start + 1, end - self._overlap_chars)
            start = next_start
        return pieces

    def chunk(self, text: str, *, default_heading: str = "Document") -> list[ChunkSlice]:
        """Split `text` into heading-aware ChunkSlice records."""
        stripped = text.strip()
        if not stripped:
            return []

        heading_stack: list[tuple[int, str]] = []
        sections: list[tuple[str, list[str]]] = []
        current_heading = default_heading
        current_lines: list[str] = []

        for raw_line in stripped.splitlines():
            match = _HEADING_RE.match(raw_line.strip())
            if match:
                if any(line.strip() for line in current_lines):
                    sections.append((current_heading, current_lines))
                level = len(match.group(1))
                title = match.group(2).strip()
                while heading_stack and heading_stack[-1][0] >= level:
                    heading_stack.pop()
                heading_stack.append((level, title))
                current_heading = " > ".join(item[1] for item in heading_stack)
                current_lines = []
            else:
                current_lines.append(raw_line)

        if any(line.strip() for line in current_lines):
            sections.append((current_heading, current_lines))
        elif not sections and heading_stack:
            sections.append((current_heading, [current_heading]))

        slices: list[ChunkSlice] = []
        idx = 0
        for heading, lines in sections:
            body = "\n".join(lines).strip()
            for segment in self._split_long_section(body):
                slices.append(ChunkSlice(chunk_index=idx, heading=heading, content=segment))
                idx += 1
        return slices
