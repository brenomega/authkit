# v0.1 requirement traceability

[English](TRACEABILITY.md) | [Português (Brasil)](TRACEABILITY-ptBR.md)

English is authoritative when translations differ.

This matrix links requirements to components and checks. The signed release report records the outcome by identity. See the [acceptance criteria](release/RELEASE_GATES.md).

| ID | Normative disposition | Main implementation/migration | Tests or proof |
| --- | --- | --- | --- |
| AK-001 | Google and allowlisted generic OIDC RP; state/nonce/PKCE; `(issuer, subject)`; no email auto-link; explicit link/unlink; discard provider tokens | Social controllers/services/clients; V20 | Social identity, issuer, concurrency and live provider flows |
| AK-002 | Secure request/confirm/cancel email change with old-address notice and revocation | `EmailChangeService`; V17 | Positive, replay, collision and concurrent-winner tests |
| AK-003 | ACTIVE/SUSPENDED/DELETION_PENDING and irreversible anonymization; full suspend/reactivate | Lifecycle/admin services; V15–V16 | State, authority, audit and migration tests |
| AK-004 | Configurable 0–30-day deletion grace (default 7), cancel, idempotent anonymize/purge | Lifecycle/anonymization services; V15–V18 | Boundary, retry, cancellation and purge-permission tests |
| AK-005 | Only USER/PLATFORM_ADMIN; safe legacy migration; last-admin guard; personal `tenant_id`; global OAuth clients | Security/admin/tenant code; V15 | Fresh/upgrade roles and DB trigger tests; platform-admin filter regression |
| AK-006 | Nullable password for social-only accounts | User/auth services; V15 | Entity/login/social-only and PostgreSQL tests |
| AK-007 | Explicit public or restricted registration | Registration/config validator | Both modes and production fail-fast tests |
| AK-008 | Conventional GET/POST authorize, exact redirects, standard errors, Code+PKCE S256/state/nonce | OAuth controller/service; V21 | Browser-transaction, redirect and PKCE tests |
| AK-009 | Opaque rotating OAuth refresh families; replay revokes family | OAuth service/entities; V21 | Serial/concurrent rotation and replay-revocation tests |
| AK-010 | Standard userinfo/introspection/revocation; correct token classes/security chains; discovery/JWKS/ID token | OAuth/security code | Wire, audience, authentication, revocation and token-class tests |
| AK-011 | Signed expiring resumable one-time login/consent transaction | OAuth transaction codec/service; V21, V29 | Inspect/approve/deny/replay/audit rollback tests |
| AK-012 | One-shot non-HTTP admin bootstrap plus complete stepped-up platform admin plane | Bootstrap runner/service, admin plane; V25 | Serialized singleton, repeat rejection, audit rollback, cursor/session/admin tests and clean golden CLI drill |
| AK-013 | Safe session metadata, bounded lastSeen, authenticated first-party introspection and immediate revocation | Session metadata/storage/introspection; V19 | Redis 7/JDBC, paging, throttling and HTTP revocation tests |
| AK-014 | Atomic recovery and one-time storage with safe commit/retry/compensation | TokenStorage Redis Lua/JDBC and recovery services; V17 | Fault injection and real Redis/PostgreSQL claim lifecycle tests |
| AK-015 | Concurrent-safe confirmation and other one-time state | Registration/email-change locking | Barrier tests with exactly one winner |
| AK-016 | Required external operator templates, restricted renderer, safe fragment action URL, honest provider acceptance/retry | Email renderer/providers/outbox; V22 | Template traversal/variables, timing and local SMTP acceptance |
| AK-017 | Critical audit synchronous and transactional; audit failure aborts mutation | Security event classification/service | Rollback fault-injection integration tests |
| AK-018 | Separate retention delete role/procedure and audited purge | Retention gateway; V18/V23 | PostgreSQL real-role permission and purge-log tests |
| AK-019 | Reject absent/ambiguous `token_use`; strict token classes | JWT decoder/use policy | Negative token fixture and decoder tests |
| AK-020 | No test profiles/private keys in production artifacts/context | Maven/Docker/.dockerignore/inspection scripts | JAR, exact context and final local image inspection |
| AK-021 | Monotonic concurrency-safe passkey counter; step-up and last-authenticator invariant | Passkey/social/MFA services; V16/V20 | CAS/replay/concurrency and authenticator-removal tests |
| AK-022 | Complete versioned export without secrets | Profile/export services | Full fixture/redaction and step-up/audit coverage |
| AK-023 | Canonical prod profile and hardened AuthKit+PG17+Redis7+TLS Compose with mounted secrets | `application-prod.yml`, `deploy/golden`, V23 | Fresh V1–V29 install, TLS, bootstrap and operator smoke |
| AK-024 | Retry-After, duplicate rejection, strict JSON, HTTPS CORS, trusted proxy peers, high-risk Redis fail-closed | Edge filters/config | Negative HTTP, proxy spoof/depth and failure tests |
| AK-025 | Semantic OpenAPI, schemas/validation/headers/examples/errors/pagination, AuthKit requestId vs standard OAuth wire | OpenAPI, response/error handling | Semantic contract and manual correlation tests |
| AK-026 | Complete negative/concurrency/one-time matrix | Cross-cutting test suites | Clean suite, PostgreSQL 17 and Redis 7 integration and negative corpus |
| AK-027 | Real TLS/providers/client/JWKS proofs | Reproducible instructions/scripts boundary | Browser topologies, provider acceptance, external clients, conformance and rotation |
| AK-028 | Backup/restore, controlled failure, alert/runbook, mixed/burst/4h soak | Operations docs and proof scripts | Off-host recovery, alert routing and four-hour reference workload |
| AK-029 | Blocking scans, amd64/arm64 OCI digest, SBOM, checksums, signature, provenance | CI and local evidence automation | Pinned scans, registry index, SBOM and source-bound attestations |
| AK-030 | Complete normative EN and integral pt-BR docs; same-site and cross-site examples | Canonical docs and `samples/` | Resource-server tests, JS syntax and link/pair scan pass |
| AK-031 | Apache-2.0 and mandatory OSS policies; DCO/no CLA; POM metadata | Root policy/license files and POM | Maven model/build validation |
| AK-032 | No overstated claims or obsolete prompt/audit prose in public corpus | Canonical docs and absorbed historical cleanup | Claim/reference scan and source-artifact inspection pass |
| AK-033 | Honest experimental/unsupported opt-in support matrix | Bilingual support matrix and config isolation | Defaults/regression tests |
| AK-034 | Golden prod Redis/direct/SMTP TLS/HIBP/fail-closed/TTL≤300 defaults; Resend alternative | Prod/golden config | Validator/provider tests; Compose validation |
| AK-035 | Remove phone from model, DB, DTO/export/OpenAPI/docs | User model/contracts; V15 | Compile/search and migrated-data tests |
| AK-036 | Verifiable release identity | [v0.1.0](RELEASING.md) | Verify release.json, checksums and provenance against the approved commit |
| AK-037 | `ACCEPTED` means provider acceptance, never inbox delivery | Outbox/provider model; V22 | Migration/provider/local SMTP row tests |

Promotion requires all 16 gates, independent review and maintainer approval.
