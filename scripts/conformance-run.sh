#!/usr/bin/env bash
# Runs the shared contract's core, token-lifecycle, oidc-basic, extended-grants and
# sender-constrained profiles (plus this
# repo's supplementary scenarios) against a locally started system under test.
#
# usage: scripts/conformance-run.sh [CONTRACT_DIR]            (default: .contract)
#
#   CONFORMANCE_PROFILE=sender-constrained
#     - optional: run just one profile (default: all five, in the order below)
#   CONFORMANCE_PROFILE=hardening
#     - run the Go key-rotation scenarios with their own --sut-config,
#       separately from the mTLS and logout fixtures.
#   CONFORMANCE_PROFILE=resource
#     - run the Go resource profile with its own step-up --sut-config,
#       separately from the mTLS and logout fixtures.
#
#   CONFORMANCE_REPORT_PATH=/path/to/report.json
#     - optional: forward the runner's --report to this exact file. Requires a
#       single profile (so five runs cannot silently overwrite one another) and
#       is mutually exclusive with OAUTH2_CONFORMANCE_LOGOUT_REPORT_DIR.
#
#   CONFORMANCE_PROFILE=operations
#     - run the full contract operations tree in its own step. The runner's mock
#       IdP is bound on the loopback origin in conformance/sut-config.operations.yaml
#       and the SUT's Google endpoints are overridden to it for that run only.
#       All 15 stable scenarios must pass; draft scenarios are reported (DEFER)
#       but do not fail the run. Refused with the mTLS and logout opt-ins because
#       each owns the runner's single --sut-config; also refused when the mock IdP
#       port is already busy.
#
#   SUT=go    (default) build and start this repository's server
#   SUT=rust  start the Rust reference; RUST_SUT_BIN must name a prebuilt
#             rust_oauth2_server binary (the Rust repo is never modified)
#
# Optional RFC 8705 mTLS run (opt-in, Go SUT only):
#   OAUTH2_CONFORMANCE_MTLS_FIXTURES=1 scripts/conformance-run.sh .contract
#     - generates the pinned contract's deterministic synthetic certificates
#       (examples/mtls/generate.py) into a scratch dir, starts the Go SUT's
#       native mTLS listener on a second free port, and passes --sut-config to
#       the runner. Private keys stay mode 0600 in the scratch dir and are
#       deleted on exit; only the public CA from the seed is used.
#   OAUTH2_CONFORMANCE_MTLS_FIXTURE_DIR=/path/to/generated/fixtures
#     - reuse an already generated set instead of generating one; the run fails
#       closed if any certificate/key path is missing.
#   OAUTH2_CONFORMANCE_MTLS_PORT=PORT
#     - optional fixed TLS listener port (must differ from CONFORMANCE_PORT).
#
#   OAUTH2_CONFORMANCE_LOGOUT_FIXTURES=1 scripts/conformance-run.sh .contract
#     - opt in to the OIDC logout / RFC 7592 acceptance run. The pinned
#       contract's examples/seed-logout.yaml is merged into the base seed (the
#       Go seed loader accepts one document), --sut-config points the runner's
#       loopback logout receiver at http://127.0.0.1:8099, and dynamic
#       registration is enabled for the registration draft scenarios. Default
#       runs see none of these flags.
#   OAUTH2_CONFORMANCE_LOGOUT_REPORT_DIR=/path/to/existing/dir
#     - optional: in logout opt-in mode, write per-profile runner JSON reports
#       here. The reports include structured diffs for every scenario.
#   OAUTH2_CONFORMANCE_MTLS_FIXTURES=1 and OAUTH2_CONFORMANCE_LOGOUT_FIXTURES=1
#     - refused together: both opt-ins want the runner's single --sut-config.
#
# The SUT is started in conformance mode (seed + test login) on a
# kernel-assigned port with in-memory storage. The runner is the contract's
# published one. Scenarios are the contract's own plus conformance/scenarios/
# (supplementary, see its README); both sets run against whichever SUT is
# selected, so the same fixtures gate Go and Rust. Exit status is the runner's:
# nonzero when any stable scenario fails.
set -euo pipefail

cd "$(dirname "$0")/.."
repo_root="$(pwd)"
contract_dir="$(cd "${1:-.contract}" && pwd)"
sut="${SUT:-go}"
pin="$(sed -n 's/^commit:[[:space:]]*//p' conformance-contract.yaml)"
printf '%s' "$pin" | grep -Eq '^[0-9a-f]{40}$' || { echo "conformance-contract.yaml needs a full 40-hex commit pin" >&2; exit 1; }
actual="$(git -C "$contract_dir" rev-parse HEAD)"
[ "$actual" = "$pin" ] || { echo "contract at $actual, pinned $pin" >&2; exit 1; }

work="$(mktemp -d)"
pid=""
cleanup() {
  if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  find "$work" -mindepth 1 -delete 2>/dev/null || true
  rmdir "$work" 2>/dev/null || true
}
trap cleanup EXIT

# Ask the kernel for a free port so a stray listener can never answer for us.
free_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'
}
port="${CONFORMANCE_PORT:-$(free_port)}"

# Optional mTLS run. Off by default: the ordinary profiles never see a new flag
# or listener. Any other value fails closed instead of silently disabling it.
mtls=0
case "${OAUTH2_CONFORMANCE_MTLS_FIXTURES:-0}" in
  0|false|FALSE|no|NO|"") mtls=0 ;;
  1|true|TRUE|yes|YES) mtls=1 ;;
  *) echo "OAUTH2_CONFORMANCE_MTLS_FIXTURES must be 1 to opt in (or 0/unset)" >&2; exit 1 ;;
esac
sut_config_flag=()
mtls_env=()
registration_env=()
metrics_env=()
mtls_fixture_dir=""
mtls_port=""
ops=0
hardening=0
resource=0
case "${CONFORMANCE_PROFILE:-}" in
  operations) ops=1 ;;
  hardening) hardening=1 ;;
  resource) resource=1 ;;
esac
if { [ "$ops" -eq 1 ] || [ "$hardening" -eq 1 ] || [ "$resource" -eq 1 ]; } &&
   { [ "${OAUTH2_CONFORMANCE_MTLS_FIXTURES:-0}" != 0 ] || [ "${OAUTH2_CONFORMANCE_LOGOUT_FIXTURES:-0}" != 0 ]; }; then
  echo "$CONFORMANCE_PROFILE cannot be combined with mTLS or logout opt-ins: --sut-config has one owner" >&2
  exit 1
fi
logout=0
case "${OAUTH2_CONFORMANCE_LOGOUT_FIXTURES:-0}" in
  0|"") logout=0 ;;
  1) logout=1 ;;
  *) echo "OAUTH2_CONFORMANCE_LOGOUT_FIXTURES must be 1 to opt in (or 0/unset)" >&2; exit 1 ;;
esac
if [ "$logout" -eq 1 ] && [ "$mtls" -eq 1 ]; then
  echo "logout and mTLS opt-ins cannot share the runner's --sut-config" >&2
  exit 1
fi
logout_report_dir=""
if [ "$logout" -eq 1 ]; then
  [ "$sut" = go ] || { echo "OAUTH2_CONFORMANCE_LOGOUT_FIXTURES needs SUT=go (logout seed metadata)" >&2; exit 1; }
  logout_seed="$contract_dir/examples/seed-logout.yaml"
  [ -f "$logout_seed" ] || { echo "pinned contract lacks examples/seed-logout.yaml; cannot run logout fixtures" >&2; exit 1; }
  merger="$repo_root/scripts/conformance-seed-merge.py"
  [ -f "$merger" ] || { echo "missing $merger" >&2; exit 1; }
  logout_report_dir="${OAUTH2_CONFORMANCE_LOGOUT_REPORT_DIR:-}"
  if [ -n "$logout_report_dir" ]; then
    [ -d "$logout_report_dir" ] || { echo "OAUTH2_CONFORMANCE_LOGOUT_REPORT_DIR is not a directory: $logout_report_dir" >&2; exit 1; }
    logout_report_dir="$(cd "$logout_report_dir" && pwd)"
  fi
fi
if [ "$mtls" -eq 1 ]; then
  [ "$sut" = go ] || { echo "OAUTH2_CONFORMANCE_MTLS_FIXTURES needs SUT=go (native mTLS listener)" >&2; exit 1; }
  generator="$contract_dir/examples/mtls/generate.py"
  [ -f "$generator" ] || { echo "pinned contract lacks examples/mtls/generate.py; cannot run mTLS fixtures" >&2; exit 1; }

  mtls_port="${OAUTH2_CONFORMANCE_MTLS_PORT:-}"
  if [ -z "$mtls_port" ]; then mtls_port="$(free_port)"; fi
  case "$mtls_port" in
    ''|*[!0-9]*) echo "OAUTH2_CONFORMANCE_MTLS_PORT must be a numeric port" >&2; exit 1 ;;
  esac
  [ "$mtls_port" != "$port" ] || { echo "OAUTH2_CONFORMANCE_MTLS_PORT must differ from the HTTP port ($port)" >&2; exit 1; }

  reuse_fixtures="${OAUTH2_CONFORMANCE_MTLS_FIXTURE_DIR:-}"
  if [ -n "$reuse_fixtures" ]; then
    [ -d "$reuse_fixtures" ] || { echo "OAUTH2_CONFORMANCE_MTLS_FIXTURE_DIR is not a directory: $reuse_fixtures" >&2; exit 1; }
    mtls_fixture_dir="$(cd "$reuse_fixtures" && pwd)"
  else
    mtls_fixture_dir="$work/mtls-fixtures"
    # The generator derives keys from documented public labels and verifies the
    # regenerated public CA against the pinned seed; no key is ever echoed here.
    python3 "$generator" --out "$mtls_fixture_dir" \
      --seed "$contract_dir/examples/seed.yaml" \
      --base-url "https://127.0.0.1:${mtls_port}"
  fi

  # Fail closed on any missing certificate/key path, before starting a server.
  for f in ca.pem server.pem server.key.pem \
           client-cert-a.pem client-cert-a.key.pem \
           client-cert-b.pem client-cert-b.key.pem \
           client-cert-wrong-dn.pem client-cert-wrong-dn.key.pem \
           sut-config.yaml; do
    [ -s "$mtls_fixture_dir/$f" ] || { echo "mTLS fixture missing or empty: $f (opt-in fails closed)" >&2; exit 1; }
  done
  for f in "$mtls_fixture_dir"/*.key.pem; do
    mode="$(stat -c '%a' "$f")"
    case "$mode" in
      600|400) ;;
      *) echo "mTLS private key $(basename "$f") has mode $mode; expected 0600 or stricter" >&2; exit 1 ;;
    esac
  done

  # In conformance mode the listener's client trust anchor is the public
  # mtls.client_ca in the pinned seed. Setting OAUTH2_MTLS_CLIENT_CA_FILE too
  # is ambiguous and refused by the Go config, so it is deliberately omitted.
  mtls_env=(
    "OAUTH2_MTLS_ADDR=127.0.0.1:${mtls_port}"
    "OAUTH2_MTLS_CERT=${mtls_fixture_dir}/server.pem"
    "OAUTH2_MTLS_KEY=${mtls_fixture_dir}/server.key.pem"
    "OAUTH2_MTLS_BASE_URL=https://127.0.0.1:${mtls_port}"
  )
  sut_config_flag=(--sut-config "${mtls_fixture_dir}/sut-config.yaml")
fi

# The contract's reference seed is used as is: its issuer
# (http://localhost:8080) is asserted literally by the iss and metadata
# scenarios, so the SUT advertises exactly that issuer while listening on a
# free port. The runner only reaches the SUT through --base-url and never
# follows a redirect, so the listen address and the issuer string are
# independent here.
# The seed's private_key_jwt fixture is applied like any other client: the
# contract's synthetic JWKS carries public key material only and is validated
# by the same registration rules as a dynamically registered client.
cp "$contract_dir/examples/seed.yaml" "$work/seed.yaml"
if [ "$logout" -eq 1 ]; then
  python3 "$merger" --base "$contract_dir/examples/seed.yaml" \
    --extra "$logout_seed" --out "$work/seed.yaml"
  [ -s "$work/seed.yaml" ] || { echo "seed merge produced an empty seed" >&2; exit 1; }
  printf 'logoutReceiver:\n  origin: http://127.0.0.1:8099\n  path: /backchannel-logout\n' \
    >"$work/logout-sut-config.yaml"
  sut_config_flag=(--sut-config "$work/logout-sut-config.yaml")
  # Conformance mode already implies open registration; set it explicitly so
  # the RFC 7592 scenarios run with the same flag a non-conformance SUT needs.
  registration_env=(OAUTH2_DYNAMIC_REGISTRATION=1)
fi
if [ "$ops" -eq 1 ]; then
  [ "$sut" = go ] || { echo "operations requires SUT=go" >&2; exit 1; }
  ops_config="$repo_root/conformance/sut-config.operations.yaml"
  [ -f "$ops_config" ] || { echo "missing $ops_config" >&2; exit 1; }
  sut_config_flag=(--sut-config "$ops_config")
  mock_origin="$(sed -n 's/^[[:space:]]*origin:[[:space:]]*//p' "$ops_config" | head -1)"
  case "$mock_origin" in
    http://127.0.0.1:[0-9]*) mock_port="${mock_origin##*:}" ;;
    *) echo "sut-config.operations.yaml needs a loopback http mockIdp.origin" >&2; exit 1 ;;
  esac
  # Fail closed rather than let a stray listener answer as the mock IdP.
  python3 "$repo_root/scripts/check-loopback-port.py" --port "$mock_port" || {
    echo "mock IdP port $mock_port is busy; refusing to run operations" >&2
    exit 1
  }
  metrics_env=(
    OAUTH2_METRICS_ENABLED=true
    OAUTH2_GOOGLE_CLIENT_ID=conformance-dummy-client
    OAUTH2_GOOGLE_CLIENT_SECRET=conformance-dummy-secret
    "OAUTH2_GOOGLE_AUTH_URL=${mock_origin}/authorize"
    "OAUTH2_GOOGLE_TOKEN_URL=${mock_origin}/token"
    "OAUTH2_GOOGLE_USERINFO_URL=${mock_origin}/userinfo"
    OAUTH2_SOCIAL_DEFAULT_RETURN_TO=/profile
  )
fi
if [ "$hardening" -eq 1 ]; then
  [ "$sut" = go ] || { echo "hardening requires SUT=go" >&2; exit 1; }
  hardening_config="$repo_root/conformance/sut-config.hardening.yaml"
  [ -f "$hardening_config" ] || { echo "missing $hardening_config" >&2; exit 1; }
  sut_config_flag=(--sut-config "$hardening_config")
fi
if [ "$resource" -eq 1 ]; then
  [ "$sut" = go ] || { echo "resource requires SUT=go" >&2; exit 1; }
  resource_config="$repo_root/conformance/sut-config.resource.yaml"
  [ -f "$resource_config" ] || { echo "missing $resource_config" >&2; exit 1; }
  sut_config_flag=(--sut-config "$resource_config")
fi
issuer="$(sed -n 's/^issuer:[[:space:]]*//p' "$work/seed.yaml")"
[ -n "$issuer" ] || { echo "seed.yaml has no issuer" >&2; exit 1; }
if [ "$logout" -eq 1 ]; then
  if ! python3 "$merger" --check-receiver-port 8099; then
    echo "logout receiver port 127.0.0.1:8099 is already in use" >&2
    exit 1
  fi
fi

# Disposable test-only session secret. Generated at run time (32 hex bytes)
# rather than hard-coded, so no fixed credential-looking literal is committed.
test_session_secret="$(openssl rand -hex 16)"

# Resolve the profile set, and fail closed on report-path misuse, *before* any
# SUT build or server start so an invalid invocation never wastes work or
# leaves a temp server alive.
profiles=(core token-lifecycle oidc-basic extended-grants sender-constrained)
if [ "$ops" -eq 1 ]; then
  profiles=(operations)
elif [ "$hardening" -eq 1 ]; then
  profiles=(hardening)
elif [ "$resource" -eq 1 ]; then
  profiles=(resource)
elif [ -n "${CONFORMANCE_PROFILE:-}" ]; then
  case "$CONFORMANCE_PROFILE" in
    core|token-lifecycle|oidc-basic|extended-grants|sender-constrained) profiles=("$CONFORMANCE_PROFILE") ;;
    *) echo "CONFORMANCE_PROFILE must be one of: ${profiles[*]} (or operations, hardening, resource)" >&2; exit 1 ;;
  esac
fi

# --report is a single file: a multi-profile run would silently overwrite it,
# and logout's per-profile reports must not race with the explicit path.
if [ -n "${CONFORMANCE_REPORT_PATH:-}" ] && [ "${#profiles[@]}" -gt 1 ]; then
  echo "CONFORMANCE_REPORT_PATH requires a single profile" >&2
  exit 1
fi
if [ -n "${CONFORMANCE_REPORT_PATH:-}" ] && [ -n "${OAUTH2_CONFORMANCE_LOGOUT_REPORT_DIR:-}" ]; then
  echo "CONFORMANCE_REPORT_PATH and OAUTH2_CONFORMANCE_LOGOUT_REPORT_DIR are mutually exclusive" >&2
  exit 1
fi

case "$sut" in
  go)
    go build -o "$work/oauth2-server" ./cmd/oauth2-server
    printf 'placeholder-key-material' >"$work/signing.key"
    chmod 600 "$work/signing.key"
    env \
    OAUTH2_ADDR="127.0.0.1:${port}" \
    OAUTH2_ENVIRONMENT=test \
    OAUTH2_ISSUER="$issuer" \
    OAUTH2_SIGNING_KEY_FILE="$work/signing.key" \
    OAUTH2_SESSION_SECRET="${test_session_secret}" \
    OAUTH2_COOKIE_SECURE=false \
    OAUTH2_CONFORMANCE_MODE=1 \
    OAUTH2_CONFORMANCE_SEED="$work/seed.yaml" \
      "${metrics_env[@]}" \
      "${mtls_env[@]}" \
      "${registration_env[@]}" \
      "$work/oauth2-server" >"$work/server.log" 2>&1 &
    pid=$!
    ;;
  rust)
    [ -x "${RUST_SUT_BIN:-}" ] || { echo "SUT=rust needs RUST_SUT_BIN=/path/to/rust_oauth2_server" >&2; exit 1; }
    OAUTH2_CONFORMANCE_MODE=1 \
    OAUTH2_CONFORMANCE_SEED="$work/seed.yaml" \
    OAUTH2_ENV=test \
    OAUTH2_DATABASE_URL=sqlite::memory: \
    OAUTH2_JWT_SECRET="$(openssl rand -hex 32)" \
    OAUTH2_SESSION_KEY="$(openssl rand -hex 64)" \
    OAUTH2_SERVER_HOST=127.0.0.1 \
    OAUTH2_SERVER_PORT="$port" \
      "$RUST_SUT_BIN" >"$work/server.log" 2>&1 &
    pid=$!
    ;;
  *)
    echo "SUT must be go or rust (got $sut)" >&2
    exit 1
    ;;
esac

ready=0
for _ in $(seq 1 100); do
  if ! kill -0 "$pid" 2>/dev/null; then
    echo "FAIL: server exited before becoming ready; log:" >&2
    cat "$work/server.log" >&2
    exit 1
  fi
  if curl -fsS "http://127.0.0.1:${port}/ready" >/dev/null 2>&1; then ready=1; break; fi
  sleep 0.1
done
[ "$ready" -eq 1 ] || { echo "FAIL: server never became ready" >&2; cat "$work/server.log" >&2; exit 1; }

if [ "$mtls" -eq 1 ]; then
  mtls_ready=0
  for _ in $(seq 1 100); do
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "FAIL: server exited before the mTLS listener became ready; log:" >&2
      cat "$work/server.log" >&2
      exit 1
    fi
    # --cacert is the generated *public* CA; never print key material.
    if curl -fsS --cacert "$mtls_fixture_dir/ca.pem" "https://127.0.0.1:${mtls_port}/ready" >/dev/null 2>&1; then mtls_ready=1; break; fi
    sleep 0.1
  done
  [ "$mtls_ready" -eq 1 ] || { echo "FAIL: mTLS listener never became ready" >&2; cat "$work/server.log" >&2; exit 1; }
  echo "mTLS listener ready at https://127.0.0.1:${mtls_port} (public CA from pinned seed)"
fi

# One scenario tree: the contract's plus this repo's supplementary ones.
# Operations runs the full contract operations/ tree; drafts are reported by
# the runner as DEFER and only a stable failure fails the run.
mkdir -p "$work/scenarios/local"
cp -R "$contract_dir/scenarios/." "$work/scenarios/"
cp -R "$repo_root/conformance/scenarios/." "$work/scenarios/local/"

for profile in "${profiles[@]}"; do
  report_flag=()
  if [ "$logout" -eq 1 ] && [ -n "$logout_report_dir" ]; then
    report_flag=(--report "$logout_report_dir/${profile}-report.json")
  elif [ -n "${CONFORMANCE_REPORT_PATH:-}" ]; then
    report_flag=(--report "$CONFORMANCE_REPORT_PATH")
  fi
  echo "== contract runner: ${profile} profile against the ${sut} server (port ${port}) =="
  pnpm --dir "$contract_dir/runner" exec tsx src/cli.ts run \
    --base-url "http://127.0.0.1:${port}" \
    --scenarios "$work/scenarios" \
    --profile "$profile" \
    "${sut_config_flag[@]}" \
    "${report_flag[@]}" \
    --implementation "${sut}-oauth2-server"
done
