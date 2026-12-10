# Social login (operations profile §4)

`GET /auth/login/{provider}` and `GET /auth/callback/{provider}` implement the
authorization-code flow against an external identity provider. The routes are
mounted whenever at least one provider is configured, independent of
`OAUTH2_CONFORMANCE_MODE`.

## Provider registry

Known providers: `google`, `github`, `microsoft`, `azure`, `okta`, `auth0`.
A provider is **configured** only when both of its credentials are non-empty:

```
OAUTH2_GOOGLE_CLIENT_ID
OAUTH2_GOOGLE_CLIENT_SECRET
OAUTH2_GITHUB_CLIENT_ID
OAUTH2_GITHUB_CLIENT_SECRET
OAUTH2_MICROSOFT_CLIENT_ID
OAUTH2_MICROSOFT_CLIENT_SECRET
OAUTH2_AZURE_CLIENT_ID
OAUTH2_AZURE_CLIENT_SECRET
OAUTH2_OKTA_CLIENT_ID
OAUTH2_OKTA_CLIENT_SECRET
OAUTH2_AUTH0_CLIENT_ID
OAUTH2_AUTH0_CLIENT_SECRET
```

`okta` and `auth0` are single-tenant providers whose endpoints need a domain
that this cut cannot configure, so they stay unconfigured even with
credentials set; setting their variables never sends a secret to a placeholder
host.

Credentials are held as redacting `config.Secret` values: they are never
logged, returned in an error body or echoed in a redirect. No credential value
is stored in this repository, its fixtures or its tests; conformance uses
placeholder values only. A known provider without both credentials is rejected
with `400 {"error":"provider_not_configured"}` on login; an unknown provider is
rejected with `invalid_request`.

Authorize, token and userinfo endpoints are the real providers' fixed URLs
outside conformance mode. The `provider-base-url-configurable` capability is
off by default and becomes active only when a complete set of loopback
endpoint overrides is accepted at config load:

```
OAUTH2_GOOGLE_AUTH_URL=http://127.0.0.1:8098/authorize
OAUTH2_GOOGLE_TOKEN_URL=http://127.0.0.1:8098/token
OAUTH2_GOOGLE_USERINFO_URL=http://127.0.0.1:8098/userinfo
```

The same triple exists for every known provider. An override is refused unless
`OAUTH2_CONFORMANCE_MODE=1` and all three URLs are absolute `http` loopback
origins with a path and no userinfo, query or fragment: a partial set, a
non-loopback or `https` origin, or any override outside conformance mode aborts
startup. With no active override, production endpoints are unchanged and the
capability is not advertised. Operations mode uses the runner's fixed mock IdP
at `http://127.0.0.1:8098` and refuses to run if that port is busy.

For conformance runs, `OAUTH2_SOCIAL_DEFAULT_RETURN_TO` may set the post-login
destination used when a login request omits `return_to` (conformance mode
only, same-origin absolute path, e.g. `/profile`). It is validated at config
load and again through `SafeReturnTo` on every request; the configured path is
mounted so the destination is a real route. The default without it stays `/`.

## CSRF state and PKCE

Login issues a fresh 256-bit `state`, stores it in a signed, HTTP-only cookie,
and binds the provider name and (where supported) a PKCE S256 verifier to it.
The redirect carries `client_id`, `redirect_uri` (`<issuer>/auth/callback/<provider>`),
`response_type=code`, `scope`, `state` and, for PKCE providers, `code_challenge`
with `code_challenge_method=S256`.

The callback checks, in order:

1. missing `state` cookie or query `state` -> `403 access_denied`;
2. state mismatch or replay -> `403 access_denied`;
3. provider path differing from the session's provider -> `400 invalid_request`;
4. unsupported provider -> `400 invalid_request`.

The state is single use: **every** callback clears it, including callbacks
rejected by a later guard. A successful callback exchanges the code at the
provider token endpoint, fetches userinfo, maps the identity to a local user
named `<provider>:<sub>` (creating one when absent), establishes the regular
login session and redirects to a validated same-origin path (default `/`, served
by a minimal landing handler). Upstream failures never expose provider URLs,
tokens or bodies.
