# Changelog

All notable changes are documented here. AuthKit uses Semantic Versioning; compatibility is maintained within `0.1.x`, and a future `0.2.0` may include documented breaking changes.

## [0.1.0]

- Initial self-hosted release for new SaaS deployments. Includes first-party sessions, local MFA and passkeys, Google and configured OIDC federation, OAuth 2.0 Authorization Code with mandatory PKCE S256, and an audited administrative API.
- PostgreSQL 17, authenticated Redis 7 and Caddy form the supported single-host deployment. Email delivery uses a durable outbox with SMTP over TLS or Resend.
- The release includes English and Brazilian Portuguese guides, browser examples, an OpenAPI contract, signed source and JAR downloads, and a multi-architecture OCI image.
- The authorization flow handles silent requests, fresh authentication and authorization-code replay. Flyway V29 links issued credentials to the original code and preserves authentication time.

## [0.1.0-rc.7] - Release candidate

- Persist authorization-code replay audit events synchronously and track migration V29 in the PostgreSQL restore check.

## [0.1.0-rc.6] - Release candidate

- Enforce OIDC silent interaction and reauthentication requirements, bind ID-token hints, and preserve original authentication time.
- Reject unsupported Request Objects and Request URIs with the OIDC protocol errors.
- Revoke tokens issued from a consumed authorization code on a verified replay.

## [0.1.0-rc.5] - Release candidate

- Decode social OIDC discovery with the configured JSON mapper.
- Pull the pinned release scanners on clean build hosts before recording their identities.

## [0.1.0-rc.4] - Release candidate

- Accept form-encoded OpenID Connect authorization requests with the existing PKCE S256 and redirect checks.
- Build and attest operator downloads and the OCI index from the official candidate tag.

## [0.1.0-rc.3] - Unreleased

- Retry Redis-backed abuse coordination after transient startup failures and report unavailable mandatory protection in aggregate health.
- Preserve the local lockout budget when distributed coordination becomes available.

## [0.1.0-rc.2] - Unreleased

- Accept an omitted OIDC nonce for Authorization Code and preserve a supplied nonce in the ID token.
- Support bearer-authenticated GET and POST on UserInfo.
- Complete passkey and TOTP login in the same-site sample.
- Verify source, OCI digest, checksums and signed provenance before golden-path installation.
- Update Bouncy Castle and validate the contents of the golden deployment source archive.

## [0.1.0-rc.1] - Unreleased



### Added

- First-party authentication, rotating sessions, MFA, passkeys, Google and allowlisted generic OIDC federation.
- OAuth 2.0/OIDC Authorization Code with PKCE S256, resumable server-side authorization/consent transactions, opaque rotating OAuth refresh families, userinfo, introspection, revocation, discovery, and JWKS.
- Secure email change, suspension/reactivation, deletion grace/cancellation, irreversible anonymization, retention-only audited deletion, and a secret-free versioned user export.
- Offline one-shot first-administrator bootstrap and a `PLATFORM_ADMIN` control plane with signed pagination cursors and local step-up.
- Durable authentication email outbox, restricted operator-owned templates, provider-acceptance semantics, auditing, metrics, golden-path deployment, executable examples, and proof tooling.
- Apache-2.0 licensing, DCO contribution policy, security reporting, governance, support, and community conduct policies.

### Changed

- Roles are restricted to `USER` and `PLATFORM_ADMIN`; `tenant_id` is an opaque per-person partition and OAuth clients are instance-global.
- Session and administrative listings use bounded signed cursors without PII.
- Email confirmation tokens use URL fragments and JSON-body submission.
- Recovery-token lookup identifiers use keyed digests.
- Production defaults require Redis 7, direct durable outbox dispatch, SMTP TLS or explicit Resend selection, HIBP, strict proxy/origin configuration, and access-token TTL no greater than 300 seconds.

### Security

- First-party access, OAuth access, and ID token classes require explicit, mutually exclusive `token_use` values.
- Test keys and the test profile are confined to test resources and excluded from production artifacts and Docker build context.
- One-time confirmation, recovery, authorization, refresh, email-change, and passkey-counter boundaries are concurrency-safe and fail closed across the supported Redis/PostgreSQL path.
- Critical audit persistence participates synchronously in the protected mutation transaction.
