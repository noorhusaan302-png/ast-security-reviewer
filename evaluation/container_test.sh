#!/bin/sh
# Builds the image and verifies the running container. Needs docker, curl and openssl.
set -eu
cd "$(dirname "$0")/.."
image=ast-reviewer:container-test
name="ast-reviewer-test-$$"
volume="$name-replay"
secret=$(openssl rand -hex 32)
cleanup() {
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker volume rm "$volume" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
fail() { echo "FAIL: $1" >&2; docker logs --tail 40 "$name" >&2 || true; exit 1; }
pass() { echo "PASS: $1"; }

docker build -q -t "$image" . >/dev/null
docker run -d --name "$name" --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true \
    --memory 768m --cpus 2 --pids-limit 256 -p 127.0.0.1::8080 -v "$volume:/var/lib/reviewer/replay" \
    -e GITHUB_WEBHOOK_SECRET="$secret" "$image" >/dev/null

wait_ready() {
    base="http://$(docker port "$name" 8080/tcp | head -1)"
    i=0
    until curl -fsS "$base/readyz" >/dev/null 2>&1; do
        i=$((i + 1)); [ "$i" -lt 60 ] || fail "service did not become ready"
        sleep 1
    done
}
status() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
deliver() {
    status -X POST "$base/api/webhook/github" -H 'X-GitHub-Event: pull_request' \
        -H "X-Hub-Signature-256: $1" --data-binary "$body"
}

wait_ready
pass "ready"
[ "$(docker exec "$name" id -u)" = 10001 ] || fail "process is not uid 10001"
pass "runs as non-root uid 10001"
if docker exec "$name" touch /app/probe 2>/dev/null; then fail "root filesystem is writable"; fi
pass "root filesystem is read-only"

body='{"number":1,"source_code":"class T { void q(java.sql.Statement s, String id) throws Exception { s.execute(\"SELECT \" + id); } }"}'
signature="sha256=$(printf '%s' "$body" | openssl dgst -sha256 -hmac "$secret" -r | cut -d' ' -f1)"
[ "$(deliver "sha256=$(printf '0%.0s' $(seq 64))")" = 401 ] || fail "forged signature accepted"
pass "forged signature rejected"
[ "$(deliver "$signature")" = 200 ] || fail "signed delivery rejected"
pass "signed delivery analyzed"
[ "$(deliver "$signature")" = 409 ] || fail "replay accepted"
pass "replay rejected"

docker kill "$name" >/dev/null
docker start "$name" >/dev/null
wait_ready
[ "$(deliver "$signature")" = 409 ] || fail "replay accepted after crash restart"
pass "replay protection survives a killed process"

curl -fsS "$base/metrics" | grep -q '^reviewer_webhook_requests_total{status="409"}' || fail "metrics missing"
pass "metrics exposed"
if docker logs "$name" 2>&1 | grep -F -e "$secret" -e 'SELECT ' >/dev/null; then fail "secret or source in logs"; fi
pass "logs contain neither the secret nor submitted source"

docker stop -t 30 "$name" >/dev/null
code=$(docker inspect -f '{{.State.ExitCode}}' "$name")
[ "$code" = 143 ] || [ "$code" = 0 ] || fail "unclean shutdown, exit $code"
pass "graceful shutdown"
