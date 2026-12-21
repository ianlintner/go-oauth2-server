# PostgreSQL and HTTP telemetry (v0.6 operations slice)

## Operational routes

| Route | Purpose |
| --- | --- |
| `GET /health` and `GET /healthz` | Liveness aliases (`{"status":"ok","service":...}`, ISO timestamp); no storage access. |
| `GET /ready` | Readiness: storage ping (`checks.database`), plus non-secret conformance detail on `OAUTH2_CONFORMANCE_MODE=1` (§3). |
| `GET /metrics` | Prometheus text, opt-in with `OAUTH2_METRICS_ENABLED=true`; restrict scraper access at the network edge. |
| `GET /events/health` | Event-stream health (operations profile §5); reports the stream state without exposing events. |
| `GET /auth/login/{provider}` and `GET /auth/callback/{provider}` | Social login against a configured provider (see [`social-login.md`](social-login.md)); conformance mode can bind the Google endpoints to the runner's mock IdP (§7.10). |
| `POST /conformance/storage-fault` | Conformance-only fault injection (§7.9); `/ready` returns 503 while enabled, liveness stays 200. Mounted only in conformance mode. |

`OAUTH2_STORAGE_DSN` accepts a `postgres://` or `postgresql://` URL for pgx/v5 storage. Other values remain SQLite paths or `:memory:`. In production the URL must include `sslmode=require`, `verify-ca` or `verify-full` (prefer `verify-full`, with `sslrootcert` where a private CA is used); a missing, `disable`, `allow` or `prefer` value is refused at startup because those modes can fall back to cleartext. Outside production the driver default applies. The PostgreSQL adapter owns a bounded connection pool and applies an embedded SQL schema under a session-level advisory lock (`pg_advisory_lock`, matching [`internal/storage/postgres/migrate.go`](../internal/storage/postgres/migrate.go)); it refuses an unknown schema version or changed migration checksum. Use `oauth2-server migrate --status` to inspect applied migrations without signing secrets; schema upgrade and backup procedures are in [`docs/release.md`](release.md). Set up and back up the database outside this process. Do not put a password in logs, source control, or CI fixtures. The CI PostgreSQL service is ephemeral test infrastructure, not a production deployment. `OAUTH2_CONFORMANCE_MODE=1` continues to require `:memory:` to prevent seed credentials reaching durable storage.

`OAUTH2_METRICS_ENABLED=true` opts in to Prometheus text at `GET /metrics` on the **same configured listener**. It is off by default; only enable it behind network access controls if the public OAuth listener is reachable. The handler negotiates Prometheus text only (`Content-Type: text/plain; version=0.0.4; charset=utf-8`); it never switches to protobuf or OpenMetrics, so operators and the conformance runner can rely on one exposition format. `/metrics` scrapes are excluded from counting. The app also logs a validated W3C `traceparent` trace ID with the route pattern when present; malformed IDs are ignored, and raw URLs/headers are not logged by this middleware.

The following families are exposed (all `oauth2_server_` prefixed):

| Family | Type | Labels | Semantics |
| --- | --- | --- | --- |
| `http_requests_total` | counter | `method`, `route`, `status_class` | Per bounded method/ServeMux-pattern/status-class request count. Existing family; unchanged. |
| `http_request_duration_seconds` | histogram | `method`, `route`, `status_class` | Per bounded method/pattern/status-class latency with Prometheus default buckets. Existing family; unchanged. |
| `requests_total` | counter | none | Aggregate completed requests, excluding scrapes. Exactly one sample, so it can be selected unambiguously. |
| `requests_by_class_total` | counter | `status_class` | Aggregate completed requests per `2xx`/`4xx`/... class, excluding scrapes. |
| `request_duration_seconds` | histogram | none | Aggregate latency with Prometheus default buckets (`le` includes `+Inf`), excluding scrapes. |
| `failed_authentications_total` | counter | none | Rejected authentications, counted once per HTTP rejection: every `invalid_client` (token, introspection, revocation, PAR and front channel), an `invalid_grant` on a `refresh_token` grant, and a bad password or unknown user on the conformance `/auth/login` form. Successful requests and unrelated 4xx (invalid scope, malformed request, replayed authorization code) do not increment it. Deliberately unlabelled: a reason breakdown would need a separate labelled family, because the operations scenarios select this family without labels. |

Raw paths, query strings, client IDs, tokens, credentials and failure reasons are never metric labels. Aggregate families are written by the same `Wrap` middleware as the per-route families; the failed-authentication counter is written at the HTTP error boundary so each rejection counts once regardless of which endpoint detected it.

This is **not** full parity with the Rust observability crate: no OpenTelemetry span exporter, DB query instrumentation, domain-specific issuance/denial counters, dashboards, collector, or tracing backend are shipped. Those would need an explicit use case and privacy review, not an implied deployment. At the pinned contract `d033aeb` the four metrics scenarios are `stable` and pass; the `operations` profile is claimed in [`conformance.yaml`](../conformance.yaml) for its 15 stable scenarios only. The 9 `persistence/*` drafts need a shared durable store in conformance mode (deferred to the proposed epic G-OPS-PERSIST); `ready-503-when-storage-unhealthy` and `callback-success-with-mock-idp` pass but remain drafts. PostgreSQL runs the existing shared storage contract suite locally and in CI; the pinned black-box conformance runner exercises the claimed HTTP profiles with SQLite's isolated conformance seed.

Local disposable database test:

```sh
OAUTH2_POSTGRES_TEST_DSN='postgres://test-user@127.0.0.1:5432/disposable?sslmode=disable' go test -race ./internal/storage/postgres ./internal/app
```

The test role needs `CREATE SCHEMA` and drops only the schemas it creates. Never point the test DSN at a production database.
