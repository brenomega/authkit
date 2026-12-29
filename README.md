# AuthKit by Wavern

[English](README.md) | [Português (Brasil)](README-ptBR.md)

English is authoritative when translations differ.

AuthKit is a self-hosted authentication service for a SaaS launching its first production system. It manages identities, sessions, passkeys, TOTP and social login. Your application owns the interface, organizations, subscriptions and access to business resources.

[Start with a test account](docs/GETTING_STARTED.md) · [Read the guides](docs/README.md) · [Open the portal](https://brenomega.github.io/authkit/0.1.0/en/)

## Choose a browser flow

| Application | Integration |
|---|---|
| Same site | Use [first-party sessions](samples/first-party-same-site/README.md) with a memory-only access token and an HttpOnly refresh cookie protected by CSRF. |
| Different sites | Use [Authorization Code with PKCE S256](samples/oauth-cross-site/README.md) and verify the token audience and class in your [resource server](samples/resource-server-spring/README.md). |

AuthKit accepts Google and allowlisted OIDC providers. It links identities by issuer and subject. Matching email addresses never authorize automatic linking.

## Production scope

The v0.1.0 production-ready designation applies to a greenfield initial SaaS launch within the documented golden path after the [release gates](docs/release/RELEASE_GATES.md) pass. Evaluation builds are for testing. The supported deployment uses one Linux host, Caddy for TLS, one AuthKit container, PostgreSQL 17 and authenticated Redis 7. A durable outbox dispatches email through SMTP with TLS and verified deduplication or Resend.

Plan for maintenance windows. The release excludes high availability, live migration and capacity beyond measured workloads. See the [support matrix](docs/reference/SUPPORT_MATRIX.md), [architecture](docs/architecture/SYSTEM_DESIGN.md) and [operations guide](docs/OPERATIONS.md).

## Verify and contribute

[Install and verify the signed artifacts](docs/INSTALL.md) · [API contract](docs/openapi.yaml) · [Security model](docs/SECURITY_MODEL.md) · [Releases](https://github.com/brenomega/authkit/releases)

Build from source with Java 21 and Docker. The tests use real PostgreSQL and Redis containers.

```sh
./mvnw clean verify
```

[Contribute](CONTRIBUTING.md) · [Report vulnerabilities privately](SECURITY.md) · [Support](SUPPORT.md) · [Apache License 2.0](LICENSE)
