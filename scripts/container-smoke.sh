#!/usr/bin/env bash
# Build and exercise a disposable image. SMOKE_IMAGE may name an unused tag.
set -euo pipefail
cd "$(dirname "$0")/.."

smoke_vol="go-oauth2-smoke-$$"
image="${SMOKE_IMAGE:-go-oauth2-smoke:$$}"
version=smoke-test
commit="${GITHUB_SHA:-smoke-commit}"
date=2000-01-01T00:00:00Z

fail() {
  echo "container-smoke: $*" >&2
  exit 1
}

# Never overwrite an existing tag or reuse another run's database.
if docker image inspect "$image" >/dev/null 2>&1; then fail "image already exists: $image"; fi
if docker volume inspect "$smoke_vol" >/dev/null 2>&1; then fail "volume already exists: $smoke_vol"; fi

built=false
cleanup() {
  local rc=$? ids
  ids=$(docker ps -aq --filter "label=oauth2.smoke=$smoke_vol") || rc=1
  if [[ -n "$ids" ]]; then
    xargs docker rm -f <<<"$ids" >/dev/null || rc=1
  fi
  docker volume rm -f "$smoke_vol" >/dev/null || rc=1
  if $built; then docker image rm "$image" >/dev/null || rc=1; fi
  exit "$rc"
}
trap cleanup EXIT

docker build --tag "$image" --build-arg VERSION="$version" \
  --build-arg COMMIT="$commit" --build-arg DATE="$date" .
built=true
user=$(docker inspect --type=image --format '{{.Config.User}}' "$image")
[[ "$user" == 65532:65532 ]] || fail "unexpected runtime user: $user"

run=(docker run --rm --label "oauth2.smoke=$smoke_vol")
info=$("${run[@]}" "$image" version)
[[ "$info" == "version=$version commit=$commit date=$date "* ]] || fail "wrong version: $info"
echo "$info"

status=0
refusal=$(timeout 15s "${run[@]}" "$image" 2>&1) || status=$?
[[ $status == 1 && "$refusal" == *'OAUTH2_SESSION_SECRET is required'* ]] ||
  fail "expected missing configuration (exit 1), got $status: $refusal"

# Match the Dockerfile's pinned toolchain. Only the helper changes ownership;
# no private key, SQLite sidecar or root-owned file lands in the checkout.
builder=$(awk '$1 == "FROM" && $4 == "builder" { print $2 }' Dockerfile)
docker volume create "$smoke_vol" >/dev/null
"${run[@]}" -v "$smoke_vol:/data" "$builder" sh -ec '
  umask 077
  openssl genrsa -out /data/signing.key 3072
  chmod 0600 /data/signing.key
  chown -R 65532:65532 /data
'

dev=(-e OAUTH2_ENVIRONMENT=development -v "$smoke_vol:/data")
migrate=("${run[@]}" "${dev[@]}" "$image" migrate --dsn /data/oauth2.db)
# A missing file is an operator error unless explicitly allowed for inspection.
status=0
missing=$("${migrate[@]}" --status --json 2>&1) || status=$?
[[ $status == 1 && "$missing" == *'does not exist'* ]] ||
  fail "expected missing database (exit 1), got $status: $missing"
"${migrate[@]}" --status --allow-missing --json | jq -es 'length == 1 and
  (.[0] | .driver == "sqlite" and .database_exists == false and .up_to_date == false)' >/dev/null
"${migrate[@]}" --json | jq -es 'length == 1 and
  (.[0] | .driver == "sqlite" and .database_exists == true and .up_to_date == true)' >/dev/null

OAUTH2_SESSION_SECRET=$(openssl rand -hex 32)
export OAUTH2_SESSION_SECRET
# The issuer must match the published port. Let Docker claim it atomically;
# retry a busy port rather than relying on a check-then-bind window.
for attempt in {1..5}; do
  port=$(shuf -i 49152-65535 -n 1)
  issuer="http://127.0.0.1:$port"
  if server=$("${run[@]}" -d "${dev[@]}" -p "127.0.0.1:$port:8080" \
    -e OAUTH2_ISSUER="$issuer" -e OAUTH2_SIGNING_KEY_FILE=/data/signing.key \
    -e OAUTH2_STORAGE_DSN=/data/oauth2.db -e OAUTH2_SESSION_SECRET "$image"); then
    break
  fi
  if [[ $attempt == 5 ]]; then fail 'could not start server'; fi
done
unset OAUTH2_SESSION_SECRET

for _ in {1..50}; do
  if curl -fs --max-time 2 "$issuer/ready" >/dev/null; then break; fi
  sleep 0.2
done
for path in /health /ready /.well-known/openid-configuration /.well-known/jwks.json; do
  response=$(curl -sS --max-time 3 -w '\n%{http_code}' "$issuer$path")
  code=${response##*$'\n'}
  [[ $code == 200 ]] || fail "$path returned $code"
  if [[ $path == /ready ]]; then
    jq -e '.checks.database == "ok"' <<<"${response%$'\n'*}" >/dev/null
  fi
  echo "$path: $code"
done
docker exec "$server" /usr/local/bin/oauth2-server healthcheck
echo 'container-smoke: OK'
