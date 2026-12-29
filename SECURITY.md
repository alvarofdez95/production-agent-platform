# Security Policy

## Threat Model and Core Controls (`v0.2.0`)

`production-agent-platform` is designed as a multi-tenant AI agent control plane with defense in depth across identity, data storage, LLM routing, tool execution, inter-agent delegation, and EU regulatory compliance.

1. **Multi-Tenant Isolation (Application + PostgreSQL `NOBYPASSRLS` RLS):**
   * `tenant_id` is always resolved from authenticated credentials (API Key or signed JWT), never from untrusted request payloads.
   * All 11 multi-tenant PostgreSQL tables (`tenant_quotas`, `api_keys`, `documents`, `document_chunks`, `agent_runs`, `tool_approvals`, `cost_ledger`, `audit_events`, `customers`, `sales`, `credit_notes`) enable both `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` scoped to `current_setting('app.current_tenant_id', true)`.
   * Every transaction binds tenant context via parameterized `set_config('app.current_tenant_id', ..., true)` before running SQL. Runtime ECS replicas operate under a `NOSUPERUSER NOBYPASSRLS` database role with zero DDL privileges (verified continuously in CI against live PostgreSQL 16).

2. **Credential Hygiene, Attenuation, and Atomic Key Rotation:**
   * Platform API keys use `pap_live_<key_id>_<secret>` or `pap_test_<key_id>_<secret>`. Plaintext keys are shown once at issuance or rotation; storage holds only a peppered HMAC-SHA256 digest (`AUTH_API_KEY_PEPPER`) compared in constant time (`hmac.compare_digest`).
   * `POST /v1/auth/token` exchanges verified API keys for short-lived HS256 JWTs with clamped TTL and optional privilege attenuation, strictly rejecting role escalation (`403 privilege_escalation_denied`) and JWT chaining (`403 api_key_required`).
   * `POST /v1/admin/api-keys/{key_id}/rotate` atomically revokes the previous key and issues an audited replacement.
   * Staging and production profiles fail fast on default `local-dev-*` secrets, short JWT signing keys (< 32 bytes), or wildcard CORS origins (`*`).
   * Optional `METRICS_AUTH_TOKEN` protects `GET /metrics` in constant time, and HTTP requests exceeding 1 MiB (including chunked bodies without `Content-Length`) are rejected with `413 payload_too_large`.

3. **OWASP Agentic + MCP 15/15 Controls and Mutation Resistance:**
   * **Prompt & PII Guards:** Unicode NFKC normalization, `Cf` invisible-character stripping, and Cyrillic/Greek homoglyph folding (preserving Spanish accented letters) harden `prompt_boundary.py`, `pii.py` (mod-23 DNI/NIE + mod-97 EU IBAN), and `sql_guard.py` (blocking NFKC semicolons and Unicode dashes). System prompt extraction attempts (`LLM07`) are intercepted deterministically with `system_prompt_leaked: false`.
   * **MCP v2 Governance:** Least-privilege read-only discovery with `version` and SHA-256 `schema_pin` (`MCP04`), zero-shell strict NFKC hostname validation on `run_diagnostics` (`MCP05`), anti-poisoning scans (`MCP03`), and `TaintGuard` blocking write/external-sink execution under untrusted evidence (`MCP06`).
   * **Atomic HITL & Multi-Agent Governance:** Database-atomic `claim_pending_approval()` prevents concurrent HITL double-execution across replicas (`409 Conflict`), paired with single-use HMAC-SHA256 approval tokens bound to canonical argument hashes. `AgentMessageBus` enforces HMAC-SHA256 signatures and pair-wise ACLs (`POST /v1/agents/message`, `ASI07`), while `AgentActionGuard` enforces an immutable autonomous capability manifest blocking self-escalation and deceptive urgency framing (`POST /v1/agents/action`, `ASI09`/`ASI10`).
   * **Auditability & EU Compliance:** Append-only SHA-256 hash-chained `AuditLogger` with `GET /v1/admin/audit/verify`, automatic secret redaction across audit events and JSON logs, physical GDPR Art. 17 erasure with signed `ErasureReceipt`, and immutable EU AI Act Art. 50 disclosures.

## Key Rotation Procedure

1. Rotate tenant API keys atomically via `POST /v1/admin/api-keys/{key_id}/rotate` (or issue a new key via `POST /v1/admin/api-keys` / `agent-platform create-key` and revoke the previous `key_id` via `DELETE /v1/admin/api-keys/{key_id}`).
2. Confirm the prior key returns `401 Unauthorized` and inspect `api_key.rotated` / `api_key.revoked` in the tenant audit trail.
3. For platform signing secrets (`AUTH_JWT_SECRET`, `AUTH_API_KEY_PEPPER`, `HITL_HMAC_SECRET`, `PII_PSEUDONYM_SECRET`, `METRICS_AUTH_TOKEN`), rotate values in AWS Secrets Manager and trigger a rolling ECS deployment.

## Responsible Disclosure

If you identify a security vulnerability in this repository (for example, a cross-tenant data leak, RLS bypass, JWT validation flaw, or secret exposure), please report it privately to `alvaropenk@gmail.com` before public disclosure.
