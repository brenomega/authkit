# Golden-path installation

[English](INSTALL.md) | [Português (Brasil)](INSTALL-ptBR.md)

English is authoritative when translations differ.

This procedure installs the supported single-instance v0.1 topology: AuthKit, PostgreSQL 17, authenticated Redis 7.4, and Caddy terminating TLS. Use a clean Linux host with Docker Engine and Compose v2, DNS for the public host, a valid TLS certificate, an SMTP account that requires TLS, and operator-authored email templates. Do not expose PostgreSQL, Redis, or AuthKit port 8080.

## 0. Obtain and verify the distribution

Use GitHub CLI with `gh attestation verify`, `jq` and GNU `sha256sum`. List the official releases and select the explicit version tag approved for your environment. Release candidates are for evaluation.

The evaluation prerelease uses the tag `v0.1.0-audit.1` and the v0.1.0 payload. The build runs from the staging branch. Verify the source ref and the tagged commit even after promotion.

```sh
set -euo pipefail
repo=brenomega/authkit
gh release list --repo "$repo" --exclude-drafts
read -r -p 'Approved release tag: ' tag
case "$tag" in
  v0.1.0|v0.1.0-audit.1)
    version=0.1.0
    ref=refs/heads/release/authkit-v0.1.0-final
    ;;
  v0.1.0-rc.[0-9]*)
    [[ "$tag" =~ ^v0[.]1[.]0-rc[.][0-9]+$ ]]
    version=${tag#v}
    ref=refs/tags/$tag
    ;;
  *) exit 1 ;;
esac
approved=$(gh api "repos/$repo/git/ref/tags/$tag" --jq 'select(.object.type=="commit") | .object.sha')
[[ "$approved" =~ ^[a-f0-9]{40}$ ]]
source="authkit-${version}-source.tar.gz"
jar="authkit-${version}.jar"
mkdir "authkit-download-${version}"
cd "authkit-download-${version}"
gh release download "$tag" --repo "$repo" \
  --pattern release.json --pattern checksums.sha256 --pattern "$source" \
  --pattern "$jar" --pattern bom.json --pattern bom.xml
gh attestation verify checksums.sha256 --repo "$repo" --source-ref "$ref" --source-digest "$approved"
sha256sum --strict --check checksums.sha256
commit=$(jq -er '.commit | select(test("^[a-f0-9]{40}$"))' release.json)
test "$commit" = "$approved"
image=$(jq -er --arg v "$version"   'select(.version == $v) | .image | select(test("^ghcr[.]io/brenomega/authkit@sha256:[a-f0-9]{64}$"))' release.json)
gh attestation verify "$source" --repo "$repo" --source-ref "$ref" --source-digest "$commit"
gh attestation verify "$jar" --repo "$repo" --source-ref "$ref" --source-digest "$commit"
gh attestation verify "oci://$image" --repo "$repo" --source-ref "$ref" --source-digest "$commit"
docker buildx imagetools inspect --raw "$image" > index.json
test "sha256:$(sha256sum index.json | cut -d' ' -f1)" = "${image##*@}"
jq -e '[.manifests[].platform | select(.os=="linux") | .architecture] | sort == ["amd64","arm64"]' index.json
tar -xzf "$source"
cd "authkit-${version}"
```

Run the sequence in Bash and stop if any verification fails. The attestations verify the signatures and provenance from the expected source. Check that the OCI index includes your host platform and use the full image reference for `AUTHKIT_IMAGE` in the next step.

### Acquisition without a GitHub account

For anonymous acquisition, install GitHub CLI from the [official distribution](https://github.com/cli/cli/releases) and check its checksum. Use the alternative below before extracting the archive. The verifier retrieves public attestations by digest and checks the same repository, ref and commit.

```sh
set -euo pipefail
repo=brenomega/authkit
read -r -p 'Tag: ' tag
case "$tag" in
  v0.1.0|v0.1.0-audit.1) ;;
  *) exit 1 ;;
esac
ref=refs/heads/release/authkit-v0.1.0-final
commit=$(curl -fsSL "https://api.github.com/repos/$repo/git/ref/tags/$tag" | jq -er 'select(.object.type=="commit") | .object.sha')
[[ $commit =~ ^[a-f0-9]{40}$ ]]
mkdir authkit-download-0.1.0
cd authkit-download-0.1.0
for asset in release.json checksums.sha256 authkit-0.1.0-source.tar.gz authkit-0.1.0.jar bom.json bom.xml; do
  curl -fsSL --retry 3 "https://github.com/$repo/releases/download/$tag/$asset" -o "$asset"
done
gh attestation trusted-root > trusted-root.jsonl
verify() {
  local digest=$1 subject=$2
  curl -fsSL --retry 3 "https://api.github.com/repos/$repo/attestations/$digest" |
    jq -c '.attestations[].bundle' > bundle.jsonl
  gh attestation verify "$subject" --repo "$repo" --source-ref "$ref" --source-digest "$commit" \
    --bundle bundle.jsonl --custom-trusted-root trusted-root.jsonl
}
digest() { printf 'sha256:%s' "$(sha256sum "$1" | cut -d' ' -f1)"; }
verify "$(digest checksums.sha256)" checksums.sha256
sha256sum --strict --check checksums.sha256
image=$(jq -er --arg commit "$commit" 'select(.version=="0.1.0" and .commit==$commit) | .image | select(test("^ghcr[.]io/brenomega/authkit@sha256:[a-f0-9]{64}$"))' release.json)
for asset in authkit-0.1.0-source.tar.gz authkit-0.1.0.jar; do
  verify "$(digest "$asset")" "$asset"
done
verify "${image##*@}" "oci://$image"
docker buildx imagetools inspect --raw "$image" > index.json
test "$(digest index.json)" = "${image##*@}"
jq -e '[.manifests[].platform | select(.os=="linux") | .architecture] | sort==["amd64","arm64"]' index.json
tar -xzf authkit-0.1.0-source.tar.gz
cd authkit-0.1.0
```

## 1. Prepare configuration

Copy `deploy/golden/.env.example` to `deploy/golden/.env` and replace every example value. Origins are exact HTTPS origins without wildcards. The issuer is derived from `AUTHKIT_PUBLIC_HOST` and must remain stable. Keep registration `restricted` until public signup is an intentional operator decision.

The golden internal network reserves `172.30.0.10` for Caddy and `172.30.0.20` for the separately authenticated worker/load runner. Keep `AUTHKIT_WORKER_TRUSTED_ORIGINS=172.30.0.20/32`; never trust Caddy or `172.30.0.0/24`. A worker must join the Compose `internal` network with address `.20` and present `X-Worker-Token`. Caddy deliberately does not route `/api/v1/internal/**` or `/actuator/prometheus`, so neither a public caller nor the proxy can satisfy the network factor.

Create the directory selected by `AUTHKIT_SECRETS_DIRECTORY`. Follow [the secret guide](../deploy/golden/secrets/README.md); for local Compose use directory mode `0700` and read-only secret files mode `0444`, independent random values, an RSA signing pair of at least 2048 bits, and a certificate covering the public host. Never reuse the Flyway owner password as the runtime or retention password. `email_provider_credential` is the SMTP password by default; when `AUTHKIT_EMAIL_PROVIDER_TYPE=resend`, it is instead the Resend API key and the SMTP host/user values may be empty. SMTP is supported only when the selected relay has passed the documented crash/reclaim drill and deduplicates repeated submissions by AuthKit's stable RFC 5322 `Message-ID`; after preserving that provider evidence, set `AUTHKIT_SMTP_DEDUPLICATION_GUARANTEED=true`. Production startup fails while it is false or omitted.

Create the 14 files required by [the email-template contract](EMAIL_TEMPLATES.md) in the absolute directory selected by `AUTHKIT_EMAIL_TEMPLATES_DIRECTORY`. AuthKit deliberately ships no production copy, localization, HTML, or branding.

Run the public preflight and then Compose validation before starting. Compose selects a versioned registration-mode environment file, so an omitted value or anything other than `public`/`restricted` fails configuration rather than silently choosing a default.

```sh
deploy/scripts/preflight-config.sh deploy/golden/.env
docker compose --env-file deploy/golden/.env -f deploy/golden/compose.yml config -q
```

## 2. Pull and start

Set `AUTHKIT_IMAGE` in `deploy/golden/.env` to the verified `$image` reference from the previous step. Pull the images and start the deployment:

```sh
docker compose --env-file deploy/golden/.env -f deploy/golden/compose.yml pull
docker compose --env-file deploy/golden/.env -f deploy/golden/compose.yml up -d --no-build
docker compose --env-file deploy/golden/.env -f deploy/golden/compose.yml ps
```

The first database initialization creates separate owner, runtime, and retention logins. Flyway applies migrations as the owner; normal requests use `authkit_app`; retention can delete audit data only through scoped audited functions.

Verify through TLS, never by bypassing Caddy:

```sh
curl --fail --silent --show-error https://AUTHKIT_PUBLIC_HOST/actuator/health
curl --fail --silent --show-error https://AUTHKIT_PUBLIC_HOST/.well-known/openid-configuration
```

## 3. Bootstrap the first administrator

Create a temporary local JSON document with mode `0600`; unlike container-mounted service secrets, this stays on the operator host and is read through stdin. It is a secret because it contains the initial password:

```json
{
  "email": "admin@example.com",
  "password": "replace-with-a-unique-strong-password",
  "name": "Initial Administrator",
  "termsAccepted": true,
  "privacyPolicyAccepted": true
}
```

Pass it on stdin, not as an argument:

```sh
docker compose --env-file deploy/golden/.env -f deploy/golden/compose.yml run --rm -T authkit bootstrap-admin < /secure/local/bootstrap-admin.json
```

The command is non-HTTP, locks a singleton database guard, creates one verified `PLATFORM_ADMIN`, records a synchronous critical audit event, and rejects repeats. Delete the local input through the host's recoverable secret-disposal process. Log in and enroll TOTP or a passkey immediately; administrative mutations remain blocked until a local second factor exists and each mutation has recent password plus TOTP step-up or fresh passkey authentication.

## 4. Acceptance checklist

- TLS certificate and hostname validation succeed; direct backend ports are unreachable externally.
- Public TLS returns `404` for internal/Prometheus paths even with a valid worker token; on the internal network, network-only and token-only fail while `.20` plus the token succeeds.
- Registration mode, terms/privacy versions, exact CORS origins, passkey RP, issuer, audience, and authorization UI are operator-approved.
- SMTP STARTTLS is both enabled and required; a real provider acceptance ID and separate inbox observation are recorded. `ACCEPTED` never means inbox delivery.
- A registration/confirmation/login/refresh/logout flow succeeds; confirmation and old refresh credentials fail on replay.
- PostgreSQL and Redis backups are encrypted and stored off-host; a clean-host restore drill is completed before launch.
- Alert routing, retention credentials, worker token, signing-key rotation, provider failure, Redis fail-closed behavior, and rollback procedures are exercised using [the operations guide](OPERATIONS.md).

Stopping with `docker compose down` preserves named database, Redis, and Caddy volumes. `down -v` destroys data and is not part of routine operation.
