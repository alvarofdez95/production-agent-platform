# syntax=docker/dockerfile:1

FROM python:3.12-slim AS builder

COPY --from=ghcr.io/astral-sh/uv:0.12.15 /uv /uvx /bin/

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --no-install-project \
    --extra postgres --extra aws --extra anthropic --extra openai

COPY src ./src
COPY evaluation ./evaluation
RUN uv sync --locked --no-dev --no-editable \
    --extra postgres --extra aws --extra anthropic --extra openai


FROM python:3.12-slim AS runtime

ARG APP_VERSION=0.2.0

LABEL org.opencontainers.image.title="production-agent-platform" \
      org.opencontainers.image.description="Multi-tenant production AI agent control plane with PostgreSQL RLS, multi-model failover, micro-USD FinOps, and OWASP 15/15 guardrails." \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.source="https://github.com/alvarofdez95/production-agent-platform" \
      org.opencontainers.image.licenses="MIT"

RUN groupadd --system --gid 10001 appgroup \
    && useradd --system --uid 10001 --gid 10001 --create-home appuser

WORKDIR /app
COPY --from=builder --chown=10001:10001 /app/.venv /app/.venv

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST="0.0.0.0" \
    PORT="8000"

USER 10001:10001
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"

CMD ["agent-platform", "serve", "--host", "0.0.0.0", "--port", "8000"]
