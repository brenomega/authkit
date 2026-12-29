# Your first AuthKit session

[English](GETTING_STARTED.md) | [Português (Brasil)](GETTING_STARTED-ptBR.md)

English is authoritative when translations differ.

Use a disposable Linux host and a synthetic account. You will verify a signed release, start the TLS deployment, read the protected profile and demonstrate that logout invalidates the session. The operator supplies DNS, a TLS certificate, email delivery and a browser origin.

## Start the service

1. Follow [installation](INSTALL.md) through bootstrap. Keep registration restricted and use a test mailbox for the initial account. For a release under evaluation, use only a disposable environment.
2. Confirm that `/actuator/health` reports `UP` through the public HTTPS hostname. Check that the discovery document advertises the same issuer and only `S256` for PKCE.
3. Serve the [same-site example](../samples/first-party-same-site/README.md) from the configured HTTPS origin. Set `window.AUTHKIT_URL` to your issuer before loading the script. Open the example in a current browser.

## Check the session

1. Sign in with the bootstrap account and select **Profile**. The browser sends a bearer token to `GET /api/v1/users/me`. Keep tokens out of logs and browser storage.
2. Select **Refresh**. The example sends the CSRF header with the cookies and replaces the in-memory access token. Confirm that **Profile** still works.
3. Enroll a passkey with your current password. Select **Login with passkey**, complete the browser prompt and verify the profile again.
4. Select **Logout**. Confirm that **Profile** no longer succeeds. For an independent server-side check, use the [session contract](INTEGRATOR.md) and confirm the revoked session is absent from the active list.

## Connect a second site

Use the [OAuth example](../samples/oauth-cross-site/README.md) for a separate origin. Register the exact HTTPS callback with the passkey-authenticated administrator. Follow the [integration guide](INTEGRATOR.md) for consent and token validation. The [Spring resource server](../samples/resource-server-spring/README.md) shows how to enforce a client scope.

## Stop the test

From the extracted source directory, stop the stack and keep its named volumes. Remove temporary bootstrap inputs through your secret manager. Follow the [operations guide](OPERATIONS.md) before using the host for live traffic.

```sh
docker compose --env-file deploy/golden/.env -f deploy/golden/compose.yml down
```
