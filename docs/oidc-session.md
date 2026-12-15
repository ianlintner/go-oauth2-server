# OIDC session semantics: `auth_time`, `max_age`, `prompt`, `acr`

This document records how this server implements the OIDC Core §3.1.2.1
session-claim requests (`max_age`, `auth_time`), the §3.1.2.1 `prompt` values
and their error codes, and where the `acr` / `acr_values` claims stand. It is
the prose companion to the `oidc-basic` conformance profile claimed in
`conformance.yaml` (see the README's "Conformance contract" section and, for
the measured results at the pinned contract, the closing PR for epic G-OIDC).

Pinned contract: `22561c2` (same authoritative commit as `conformance.yaml`
and `conformance-contract.yaml`).

## `auth_time`

The login session record persists the wall-clock login time (`auth_time`)
for every browser login. It is carried on the authorization request through
code issuance and emitted as the `auth_time` claim of the id_token minted from
that code.

- The login time is written when the session is issued (`POST /auth/login`),
  across all storage adapters (memory, SQLite and PostgreSQL, each with its
  own `auth_time` migration).
- It is **always** emitted for browser logins, not only when `max_age` was
  requested, so the one-shot `max_age` strip (below) can never lose the claim.
- `claims_supported` in `/.well-known/openid-configuration` advertises
  `auth_time`.
- A session whose auth time is unknown (zero) or in the future is treated as
  "not authenticated" for the purposes of `max_age` and re-authentication;
  an old row read after an upgrade has a zero auth time and therefore
  triggers re-authentication under `max_age` rather than being trusted as
  fresh.

## `max_age` (OIDC Core §3.1.2.1)

`max_age` is parsed, validated, enforced at the authorization endpoint, and
stripped one-shot from the post-login return query.

- **Validation** (`parseMaxAge` in `internal/authcode`): only a non-negative
  ASCII decimal integer within an overflow-safe bound is accepted; a negative,
  fractional, non-numeric, or over-described value is an `invalid_request`.
  `max_age=0` ("re-authenticate now") is distinguished from an absent
  `max_age`.
- **Enforcement** (`maxAgeReauthRequired` in `internal/server/oauth.go`): a
  session must re-authenticate when its auth time is unknown (zero), in the
  future, when `max_age=0`, or when the elapsed seconds exceed `max_age`. A
  positive `max_age` is always re-checked against the clock right at issuance,
  so a consent detour that outlives the bound re-authenticates instead of
  minting a code for a stale session.
- **One-shot strip**: the post-login continuation re-checks `max_age` instead
  of trusting the login detour, and the actual freshness proof is a
  server-signed, single-use re-authentication binding (see the `prompt=login`
  note) rather than a stripped query value. `max_age` is carried (not
  silently dropped) across the login round trip so a replayed query cannot
  mint a token for a stale session.
- **PAR**: a pushed request (`request_uri`) is previewed before the login
  decision so the `max_age` bound is known up front; a session created after
  the push but unrelated to this flow is still subject to the elapsed bound.
  Push time alone never satisfies `max_age`.

## `prompt` values and error codes (OIDC Core §3.1.2.1, §3.1.2.6)

`prompt` is a space-delimited, case-sensitive ASCII set. Validation
(`parsePrompt` in `internal/authcode`) rejects `none` combined with any other
value, empty/duplicated tokens, non-ASCII separators, and unknown values, all
as `invalid_request`.

| value                 | behaviour                                                                 |
| --------------------- | ------------------------------------------------------------------------- |
| `none`                | no interactive login or consent; a missing session is `login_required`, a missing approval `consent_required` (redirected with `state` and `iss`). |
| `login`               | force re-authentication even with a live session (exempt on a by-value request object per task scope); satisfied only by a server-signed, single-use re-authentication binding. |
| `select_account`      | treated like `login`: this server has one authenticated account per session, so selecting among accounts is equivalent to forcing re-authentication. |
| `consent`             | force the approval page exactly once (even when an approval is already stored); completion is proven with a server-signed, single-use consent binding. |

Re-authentication and consent completion are both proven by server-signed,
single-use bindings bound to the exact effective request and session, so a
client cannot fabricate completion and a replayed continuation cannot mint a
second code.

`interaction_required` is defined for "the End-User is required to interact
but `prompt` was set to `none`". This server has exactly two interactive
steps — login and consent — each with its own more specific `prompt=none` error
(`login_required` and `consent_required`), so `interaction_required` is never
reachable here.

## `acr` / `acr_values`

Not supported yet. The contract defines `acr` and `acr_values` only under the
`resource` profile's RFC 9470 step-up scenarios and their requirements; no
`oidc-basic` scenario or requirement uses them. They are owned by epic G-11
(step-up challenge), not this epic.

## Measured `oidc-basic` results at pin `22561c2`

The `oidc-basic` profile has 11 stable scenarios and 6 draft scenarios. The
three acceptance commands below all exit 0 at the pinned contract:

- `CONFORMANCE_PROFILE=oidc-basic scripts/conformance-run.sh .contract`
- `OAUTH2_CONFORMANCE_MTLS_FIXTURES=1 scripts/conformance-run.sh .contract`
- `OAUTH2_CONFORMANCE_LOGOUT_FIXTURES=1 CONFORMANCE_PROFILE=oidc-basic scripts/conformance-run.sh .contract`

All 11 stable scenarios pass, and the draft `oidc-basic.prompt.max-age-and-auth-time`
passes. Of the 5 `oidc-basic.logout.*` drafts, `post-logout-redirect-state-echo`
and `post-logout-redirect-unregistered-rejected` pass when the logout fixtures
are enabled (`OAUTH2_CONFORMANCE_LOGOUT_FIXTURES=1`); the remaining three
(`backchannel-logout-token-claims`, `frontchannel-logout-iframes`,
`id-token-hint-aud`) still defer. Those are logged under the G-LOGOUT epic's
evidence, not this claim — the logout scenarios are all draft and are not part
of the `oidc-basic` claim.
