# Spring resource server

[English](README.md) | [Português (Brasil)](README-ptBR.md)

English is authoritative when translations differ.

This standalone sample validates OAuth access tokens through the issuer JWKS. It verifies the signature, exact issuer and audience, expiry and `token_use=oauth_access`. The host checks `sample.read` for protected resources. A first-party token or ID token is rejected. Review the sample before adapting it.

## Configure and run

Follow the [installation guide](../../docs/INSTALL.md). Register a public client with an exact HTTPS callback and scopes `openid email profile sample.read`. Use the returned client ID as the audience. Set the values from operator configuration, never from a request.

```sh
export AUTHKIT_ISSUER=https://auth.example.test
export AUTHKIT_JWKS_URI="$AUTHKIT_ISSUER/.well-known/jwks.json"
export AUTHKIT_ACCEPTED_AUDIENCE=replace-with-registered-client-id
export AUTHKIT_ACCEPTED_TOKEN_USE=oauth_access
export SERVER_PORT=8081
cd samples/resource-server-spring
../../mvnw spring-boot:run
```

Complete [Authorization Code with PKCE](../oauth-cross-site/README.md) and send the access token in the Authorization header to `GET /sample/me` and `GET /sample/protected`. Use TLS outside loopback. Keep credentials out of logs and shell history. The host owns object permissions. `tenant_id` identifies a personal partition and `PLATFORM_ADMIN` governs AuthKit only.

## Test the boundary

From the sample directory, run `../../mvnw test` for negative cases covering class, issuer, audience and scope. Nimbus refreshes JWKS on an unknown key and rejects a key that remains absent. For immediate revocation requirements, follow the [integrator guide](../../docs/INTEGRATOR.md).
