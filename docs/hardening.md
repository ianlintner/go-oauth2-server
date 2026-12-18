# OAuth hardening in the Go server

Pinned contract: `d033aeb` ([source](../conformance-contract.yaml)). The
`hardening` profile is not yet claimed in [conformance.yaml](../conformance.yaml).
That claim is reserved for G-10 Slice 5.

## Authorization responses

The server includes the configured issuer as `iss` (RFC 9207) on both success
and error responses sent to a validated redirect URI. The issuer matches the
one in discovery. Clients should compare it with the issuer they expected.
The supported `response_mode` values are `query` (default), `fragment` and
`form_post`.

## Signing keys and rotation

The server generates RSA-3072 keys for RS256, including the ephemeral test key.
Imported RSA keys retain a 2048-bit minimum. `GET /.well-known/jwks.json`
serves public keys with `Cache-Control: public, max-age=300`. Account for that
cache lifetime when planning a rotation: a verifier may need to refresh its
cached JWKS when it sees an unfamiliar `kid`.

For a file-backed deployment, stop the server, rotate the key, then restart it
with the same `OAUTH2_SIGNING_KEY_FILE`:

```sh
oauth2-server rotate-key --key-file "$OAUTH2_SIGNING_KEY_FILE" --grace 24h
```

The CLI atomically writes a mode `0600` v1 JSON keyring. Only the active key
has private material (PKCS#8). Retired entries contain public keys and their
retirement times. The default grace period is 24 hours; `--grace 0s` removes
the previous key immediately. Choose a grace period long enough for existing
tokens that must remain verifiable.

## Conformance-only control (§7.14)

Never expose conformance mode to untrusted clients. When a rotator is wired,
`GET /conformance/capabilities` advertises `key-rotation` and the test runner
can send `POST /conformance/rotate-signing-key` with, for example,
`{"alg":"RS256","grace_seconds":60}`. The grace period must be an unsigned
integer from 0 to 31536000 seconds. Invalid requests return 400 without changing
keys. Success returns only `new_kid` and `previous_kid`. New tokens use the new
key immediately; the JWKS includes the previous public key only during grace.
Outside conformance mode the control returns 404.

## Live profile results

```sh
CONFORMANCE_PROFILE=hardening CONFORMANCE_REPORT_PATH="$TMPDIR/hardening-report.json" \
  scripts/conformance-run.sh .contract
```

At this pin the runner returned `pass`: **36/42 passed, 0 failed, 6 deferred**.
All **22/22 stable** scenarios passed. Passing scenarios cover **18/18 MUST/MUST NOT**
requirements, but only 10/18 have a stable scenario at this pin. CI requires
all stable results to pass, no failures, and explicit passes for
`hardening.key-strength.rsa-3072-default` and `hardening.jwks.new-tokens-use-new-kid`.

The Go HTTP test `TestRotationPublishesPreviousKeyOnlyDuringGrace` checks
that the key IDs differ, both public keys appear during grace, and only the
new one remains at expiry. This does not count as a runner pass for the three
JWKS drafts deferred due to upstream fixture errors (`C-V1-PROMOTE-C`):

- `kid-unique-across-rotation` combines two matchers in one object. The runner
  treats it as a literal object, but §7.14 requires a string `new_kid`.
- `old-key-published-during-grace` and `old-key-retired-after-grace` use string
  matchers on `text.body` captures that the runner parses back into JWKS objects.

Three other scenarios are intentionally deferred:

- `hardening.key-strength.prefer-ec-eddsa`: EC/EdDSA signing belongs to G-ALG.
- `pqc.default.pq-default-server-created`: post-quantum defaults belong to G-PQ.
- `hardening.jwt-bcp.cross-jwt-confusion`: the contract fixture fails during
  token setup. The stable `hardening.token-kind.refresh-and-id-token-not-bearer`
  scenario covers rejection of refresh and ID tokens as bearer credentials.
