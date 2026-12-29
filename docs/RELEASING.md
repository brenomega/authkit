# Release-candidate procedure

[English](RELEASING.md) | [Português (Brasil)](RELEASING-ptBR.md)

English is authoritative when translations differ. The repository identifies `0.1.0` as a candidate for release-gate validation. A candidate build provides audit evidence. Publication requires the maintainer's authorization.

## Candidate freeze

1. Record branch, HEAD, full working-tree status, and a patch checksum. If the tree is dirty, identify the evidence as a tree candidate and bind it to the recorded patch; do not imply that HEAD alone contains the changes.
2. Keep `revision`, `changelist`, `CHANGELOG.md`, the OpenAPI version, documentation, OCI labels, and evidence manifest coherent.
3. Run `testing/release/build-candidate-evidence.sh`. It performs the local clean build, full test suite, sample tests, JAR/context/image inspection, SBOM/checksums, and records tool availability without fabricating absent scan/signature results.
4. Run PostgreSQL 17 and Redis 7 integration tests, the documented golden fresh-install/bootstrap/manual flows, backup/restore, controlled failures, and the four-hour reference-host load and soak test.
5. Execute blocking dependency, static-code, secret, IaC, container, and supply-chain scans against the exact candidate tree and image digest.
6. Produce an OCI manifest for both `linux/amd64` and `linux/arm64`, bind CycloneDX SBOMs and checksums to it, sign the immutable digest, and create verifiable SLSA-style provenance/attestation. Local preparation must not push or publish anything.
7. Re-evaluate all 16 gates in `docs/release/RELEASE_GATES.md`. Every unavailable external action remains `NOT PROVEN`, with the required credential/environment/operator action recorded.
8. Close Gate 16 directly when the frozen candidate has zero active GA P0/P1 and all corresponding acceptance criteria are proved. Only the maintainer may later authorize a final `0.1.0` version, tag, publication, promotion, or release.

CI is supporting evidence only when it ran against the same frozen commit/tree. Historical green runs, uploaded artifacts from another commit, mock providers, and a locally built mutable tag do not satisfy release gates.

## Operator assets and verification

Run `testing/release/build-candidate-evidence.sh --multiarch --require-scans`. The `operator-assets` directory contains the source, JAR, CycloneDX SBOMs, `release.json` and `checksums.sha256` expected by the [installation guide](INSTALL.md). Check both platforms in the exported OCI index and record the verified registry digest when distribution is authorized.

For an authorized distribution, use a clean approved commit. Publish provenance attestations from the official repository for the checksum manifest, source archive, JAR and exact OCI index digest. Bind the attestations to the version ref and source commit. Run the installation guide verification commands against a clean download before counting the operator proof.

An authorized `v0.1.0-rc.N` tag runs the [candidate workflow](../.github/workflows/release-candidate.yml) in the official repository. It builds from the tag, verifies the registry index digest, publishes attestations, and stages the operator assets in a draft prerelease. Download the draft assets and verify the tag, commit, checksums and attestations before making the prerelease visible. Mark the published candidate as a prerelease and keep it excluded from the latest-release selection.


## Promotion of the approved payload

The staging workflow builds the 0.1.0 payload from `release/authkit-v0.1.0-final`. The evaluation tag identifies the commit and its prerelease carries the six artifacts. The registry uses `0.1.0-audit.1`. Run the [installation checks](INSTALL.md) and retain the full identity before the audit.

After independent GO and maintainer authorization, verify the commit, tree, checksums and digest. Promote the same bytes under the final tag without rebuilding. Verify the index and anonymous downloads before announcing the release. If a mismatch occurs, stop distribution, preserve the evidence and notify the maintainer. Report security issues through the [private channel](../SECURITY.md). Schema rollback requires a compatible snapshot restore.
