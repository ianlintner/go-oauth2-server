# OIDC session semantics: `auth_time`, `max_age`, `prompt`, `acr`

This document records how this server implements the OIDC Core §3.1.2.1
session-claim requests (`max_age`, `auth_time`), the §3.1.2.1 `prompt` values
and their error codes, and where the `acr` / `acr_values` claims stand. It is
the prose companion to the `oidc-basic` conformance profile claimed in
`conformance.yaml` (see the README's "Conformance contract" section and, for
the measured results at the pinned contract, the closing PR for epic G-OIDC).

Pinned contract: `d033aeb` (same authoritative commit as `conformance.yaml`
and `conformance-contract.yaml`).

## `auth_time`

The login session record persists the wall-clock login time (`auth_time`)
for every browser login. It is carried on the authorization request through
code issuance and emitted as the `auth_time` claim of the id_token minted from
that code.

- The login time is written when the session is issued (`POST /auth/login`),
  across every storage adapter. SQLite runs its own embedded migrations and the
  PostgreSQL adapter runs the same logical schema, while the in-memory adapter
  is backed by the SQLite store (`:memory:`); there is no separate memory-only
  migration path.
- The `auth_time` claim is omitted from an id_token when the session's auth
  time is unknown (zero), and an id_token accompanies a token response only
  when the granted scope includes `openid`.
- `claims_supported` in `/.well-known/openid-configuration` advertises
  `auth_time`.
- A session whose auth time is unknown (zero) or in the future is treated as
  "not authenticated" for the purposes of `max_age` and re-authentication;
  an old row read after an upgrade has a zero auth time and therefore
  triggers re-authentication under `max_age` rather than being trusted as
  fresh.

## `max_age` (OIDC Core §3.1.2.1)

`max_age` is parsed, validated, enforced at the authorization endpoint, and
carried (never silently dropped) across the post-login return query.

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
- **Preservation, not a one-shot strip**: `max_age` is carried intact across
  the login round trip (it is in `authorizeParamNames`), because the freshness
  requirement must survive the login detour so a replayed query cannot mint a
  token for a stale session. The actual freshness proof is a server-signed,
  single-use re-authentication binding swapped in by the login (`prompt=login`
  note below) — it is the proof that changes, not the `max_age` value.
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

The interactive login and consent pages are mounted only in conformance mode
(`internal/server/server.go`: they live under the `Conformance` branch), so
interactivity is never unconditional. Where a flow needs interaction but the
surface does not exist, the server fails closed with `access_denied`:

- On the front channel, a missing session with any prompt other than `none`
  redirects to login; if login is disabled, the redirect carries
  `error=access_denied` (`internal/server/oauth.go`).
- On a pushed request, the same "login unavailable" condition is surfaced as a
  direct `access_denied` response (no redirect, because the pushed redirect URI
  is not yet trusted) (`authorizePushed` in `internal/server/oauth.go`).
- A required approval when the approval page is not mounted likewise fails
  closed with `access_denied` (`internal/server/consent.go`), delivered to the
  validated redirect URI with `state` when one exists, or directly otherwise.
- An explicit denial on the approval page always returns
  `error=access_denied` to the validated redirect URI with `state` and `iss`,
  whatever the transport — request object or pushed request — because that URI
  has already been validated at that point (`consentSubmit` in
  `internal/server/consent.go`, OIDC Core §3.1.2.6).

The re-authentication and consent-completion bindings are single-use and bound
to the exact effective request and session, so a client cannot fabricate
completion. But the guarantee is scoped, not blanket: a positive `max_age` is
re-checked against the clock at issuance (`maxAgeReauthRequired`), and a
binding is consumed only when re-authentication is mandatory (`max_age=0`,
`prompt=login`, or `prompt=select_account`) or consent is being forced
(`spendReauth` / `spendConsent` in `internal/server/oauth.go`). A plain
verified session with no such demand mints its code without any binding.

`interaction_required` is defined for "the End-User is required to interact
but `prompt` was set to `none`". This server has exactly two interactive
steps — login and consent — each with its own more specific `prompt=none` error
(`login_required` and `consent_required`), so `interaction_required` is never
reachable here.

## `acr` / `acr_values`

`acr`, `acr_values`, `acr_values_supported` and
`unmet_authentication_requirements` are implemented (G-11 step-up) and
documented in [`docs/resource.md`](resource.md), including their appearance in
JWT access tokens, ID tokens and introspection responses. They are **not** part
of the `oidc-basic` scenarios at this pin; the step-up fixtures are exercised
under the `resource` profile.

## Measured `oidc-basic` results at pin `d033aeb`

The `oidc-basic` profile has 17 scenarios filed under `scenarios/oidc-basic/`
(11 stable, 6 draft), and the runner additionally selects two more stable
scenarios because they opt in via `profiles: [oidc-basic]`
(`hardening.token-kind.refresh-and-id-token-not-bearer` and
`token-lifecycle.metadata.required-members`), for 19 scenarios selected in
total (13 stable, 6 draft). The three acceptance commands below all exit 0 at
the pinned contract:

- `CONFORMANCE_PROFILE=oidc-basic scripts/conformance-run.sh .contract`
- `OAUTH2_CONFORMANCE_MTLS_FIXTURES=1 scripts/conformance-run.sh .contract`
- `OAUTH2_CONFORMANCE_LOGOUT_FIXTURES=1 CONFORMANCE_PROFILE=oidc-basic scripts/conformance-run.sh .contract`

Measured outcomes (recorded in the closing PR body): all 13 stable scenarios
pass. The draft `oidc-basic.prompt.max-age-and-auth-time` passes. Of the 5
`oidc-basic.logout.*` drafts, `post-logout-redirect-state-echo` and
`post-logout-redirect-unregistered-rejected` pass when the logout fixtures are
enabled (`OAUTH2_CONFORMANCE_LOGOUT_FIXTURES=1`); the remaining three
(`backchannel-logout-token-claims`, `frontchannel-logout-iframes`,
`id-token-hint-aud`) still defer. Those are logged under the G-LOGOUT epic's
evidence, not this claim — the logout scenarios are all draft and are not part
of the `oidc-basic` claim. `max-age-and-auth-time` is still a draft at the
pinned contract (its promotion is C-V1-PROMOTE-A), so its Go pass here is
evidence, not a claim.
