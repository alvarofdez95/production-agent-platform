# Security Policy

## Threat Model and Core Controls

`production-agent-platform` is designed as a multi-tenant AI agent control plane with defense in depth across identity, data storage, LLM routing, tool execution, and compliance.

1. **Multi-Tenant Isolation (Application + PostgreSQL RLS):**
   * `tenant_id` is always resolved from authenticated credentials (API Key or signed JWT), never from untrusted request payloads unless performed by a `platform_admin`.
   * Every multi-tenant PostgreSQL table enables both `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` scoped to `current_setting('app.current_tenant_id', true)`.
   * Every transaction sets tenant context through parameterized `set_config('app.current_tenant_id', ..., true)` before running queries.

2. **Credential Hygiene and Key Rotation:**
   * Platform API keys use the `pap_live_<key_id>_<secret>` or `pap_test_<key_id>_<secret>` format.
   * Plaintext keys are shown only once at creation time. The database stores only an HMAC-SHA256 digest keyed with a server-side pepper (`AUTH_API_KEY_PEPPER`).
   * Key verification uses constant-time comparison (`hmac.compare_digest`) and rejects expired or revoked records.
   * JWT validation strictly enforces `alg == "HS256"`, signature integrity, issuer, audience, and expiration (`exp`), rejecting `alg: none` and algorithm confusion attempts.
   * Staging and production profiles reject default local development secrets and wildcard CORS origins (`*`).

3. **Human-in-the-Loop, Data Protection, and EU Governance:**
   * High-impact tool calls require explicit human approval bound by single-use HMAC-SHA256 signatures over canonical arguments.
   * PII redaction, AST-based read-only SQL filtering, MCP schema pinning, taint tracking, GDPR Art. 17 physical erasure, and EU AI Act Art. 50 notices are built into the runtime pipeline.
   * Production diagnostics (`--check-config`, `/v1/admin/config`) never expose secrets or credentials in plaintext.

## Key Rotation Procedure

1. Issue a new API key for the target tenant and role via `agent-platform create-key` or `POST /v1/admin/api-keys`.
2. Deploy the new key to client workloads and verify successful authentication.
3. Revoke the previous key by `key_id` so it immediately fails authentication checks.
4. For signing secret rotation (`AUTH_JWT_SECRET`, `AUTH_API_KEY_PEPPER`, `HITL_HMAC_SECRET`), rotate values in AWS Secrets Manager and trigger a rolling ECS deployment.

## Responsible Disclosure

If you identify a security vulnerability in this repository (for example, a cross-tenant data leak, RLS bypass, JWT validation flaw, or secret exposure), please report it privately to `alvaropenk@gmail.com` before public disclosure.
