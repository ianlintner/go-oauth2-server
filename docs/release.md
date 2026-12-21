# Release and operations runbook

This runbook covers deploying, upgrading and releasing `go-oauth2-server`.
`v1.0.0` has not been tagged yet; see [`SECURITY.md`](../SECURITY.md) for the
current `main`-only security-fix policy and the planned `1.0.x` support window,
and [`CHANGELOG.md`](../CHANGELOG.md) for the still-`[Unreleased]` changes.

## Supported storage backends

Only two storage backends are supported:

- SQLite via `modernc.org/sqlite` (embedded, file path or `:memory:` outside
  production).
- PostgreSQL via pgx/v5 (`postgres://` or `postgresql://` in
  `OAUTH2_STORAGE_DSN`).

There is **no MongoDB** adapter in `go-oauth2-server`; do not plan a MongoDB
migration or expect `mongodb://` DSNs to work. Both supported adapters are
covered by the shared storage contract suite.

## Container deployment and key permissions

The [`Dockerfile`](../Dockerfile) builds a digest-pinned
`gcr.io/distroless/static-debian12:nonroot` image. It runs as UID `65532:65532`,
sets `OAUTH2_ADDR=0.0.0.0:8080` and `OAUTH2_ENVIRONMENT=production`, and has a
built-in `HEALTHCHECK` that runs `oauth2-server healthcheck`.

Files mounted into the container at `OAUTH2_SIGNING_KEY_FILE` and
`OAUTH2_MTLS_KEY` MUST be owned by `65532:65532` with mode `0600` (or `0400`).
The config loader checks only permission bits (it refuses group- or
world-accessible files); it does **not** check ownership. A root-owned `0600`
file passes config validation but cannot be read by UID `65532`, so the process
fails at read time with a permission error. Prepare key material before starting the
container, for example:

```sh
install -o 65532 -g 65532 -m 0600 signing.key /data/signing.key
```

`scripts/container-smoke.sh` builds the image and verifies the runtime user,
`version` metadata, migration status commands, signing-key permissions and the
healthcheck end to end. Run it before publishing any container image.

## PostgreSQL production TLS

In production, `OAUTH2_STORAGE_DSN` must carry `sslmode=require`,
`sslmode=verify-ca` or `sslmode=verify-full`. Prefer `sslmode=verify-full` with
`sslrootcert` pointing at your CA bundle so both encryption and server identity
are verified. Missing, `disable`, `allow` or `prefer` values are refused at
startup because they can fall back to cleartext. Never place a database password
in logs, source control or CI fixtures.

## Schema upgrades, backup and rollback

Embedded schema migrations are **forward-only** with checksum validation. The
binary refuses a downgrade with `database schema version N is newer than this
binary supports`, and refuses migrations whose checksum changed after apply.
There is no downgrade or auto-rollback path in the binary: rollback means
restoring a pre-upgrade backup.

Inspect state without any signing secrets (safe in an init container or hook):

```sh
oauth2-server migrate --status
oauth2-server migrate --status --json
```

Apply migrations with `oauth2-server migrate [--dsn DSN]` before starting the
new binary. For PostgreSQL the adapter serializes concurrent opens with a
session-level `pg_advisory_lock`; see
[`docs/operations-postgres-observability.md`](operations-postgres-observability.md).

Before upgrading, take a backup:

- SQLite: stop writers, run a clean WAL checkpoint, then copy the database file
  (and its WAL/SHM state consistently) to a dated backup location.
- PostgreSQL: run `pg_dump` (for example
  `pg_dump -Fc -f oauth2-before-upgrade.dump "$OAUTH2_STORAGE_DSN"`) and store
  the dump outside the database volume.

To roll back, stop the new binary and restore the pre-upgrade backup; do not
edit applied migrations or run an older binary against a newer schema. Verify
with `oauth2-server migrate --status --json` after any restore.

## Local verification and toolchain

Use the pinned toolchain matching `go.mod`: `GOTOOLCHAIN=go1.26.12` for builds,
tests, `govulncheck`, `staticcheck` and `gosec`. Minimum verification before a
release candidate:

```sh
GOTOOLCHAIN=go1.26.12 go test -race -count=1 ./...
GOTOOLCHAIN=go1.26.12 go vet ./...
GOTOOLCHAIN=go1.26.12 staticcheck ./...
GOTOOLCHAIN=go1.26.12 govulncheck ./...
GOTOOLCHAIN=go1.26.12 gosec -fmt=text ./...
bash scripts/container-smoke.sh
GOTOOLCHAIN=go1.26.12 bash scripts/release-gate.sh --mode rehearsal --version v1.0.0-rc.1
```

The release-gate rehearsal must report `"ok":true`; it performs no writes to
GitHub, GHCR or the repository. CI additionally runs the `verify` and `Security`
checks on the PR head.

## Release process

1. Land all changes on `main` with `verify` and `Security` green. Confirm the
   changelog still has only `## [Unreleased]`; stamping a version belongs to
   the owner, not to a feature PR.
2. The owner triggers the write-free `workflow_dispatch` rehearsal from `main`
   with the candidate version. It runs the release gate in rehearsal mode,
   builds artifacts and an SPDX SBOM, and uploads them as workflow artifacts
   without creating tags, releases or GHCR pushes.
3. After reviewing rehearsal output, the owner pushes a `vX.Y.Z` (or
   `vX.Y.Z-rc.N`) tag from `main`. The tag-triggered workflow requires approval
   from the protected `release` environment, then builds binaries, the
   container images, `checksums.txt`, SPDX SBOMs and provenance attestations.
4. Only after the tag workflow succeeds does it create the GitHub Release with
   the artifacts, marking `-rc.N` tags as prereleases.

Never push tags, stamp `[1.0.0]`, bump the conformance pin or edit `LICENSE` in
a feature PR.

## Artifact verification

Download `checksums.txt`, the SPDX SBOM (`sbom.spdx.json`) and the image SBOMs
from the release, then verify the checksums locally:

```sh
sha256sum -c checksums.txt
```

Verify image and artifact provenance with the GitHub CLI:

```sh
gh attestation verify oci://ghcr.io/ianlintner/go-oauth2-server:vX.Y.Z \
  --repo ianlintner/go-oauth2-server
gh attestation verify dist/sbom.spdx.json \
  --repo ianlintner/go-oauth2-server --predicate-type https://spdx.dev/Document
```

Check that the attested subject digest matches the digest you are deploying.
An attestation that names a different digest does not verify this artifact.

## Partial-publish recovery

If a GHCR tag is pushed before GitHub Release creation fails, do not reuse or
overwrite the tag: GHCR tags and GitHub Releases are immutable for this
workflow. Inspect the failed step, verify the already-pushed image digest, and
either complete the missing release step manually with that same verified
digest or cut the next patch/rc tag (for example `v1.0.0-rc.2`) from `main` and
re-run the full workflow. Never force-push a tag, delete and recreate a GHCR
tag, or republish an artifact under an existing version.
