# Deployment, operation and rollback

## Supported deployment

One container instance on one Linux host, bound to loopback or a private
network, behind a TLS-terminating reverse proxy that adds rate limiting. The
replay store must be a local persistent volume. Multiple replicas, network
filesystems and direct internet exposure are not supported.

## Deploy

```sh
mvn -B verify
sh evaluation/container_test.sh          # builds the image and checks the running container
export GITHUB_WEBHOOK_SECRET=...         # from your secret store, never from a committed file
REVIEWER_VERSION=1.2.0 docker compose up -d --build
curl -fsS http://127.0.0.1:8080/readyz
```

To run without a container:

```sh
GITHUB_WEBHOOK_SECRET=... REVIEWER_REPLAY_DIR="$PWD/replay-data" \
  java -XX:+ExitOnOutOfMemoryError -jar target/ast-reviewer-1.2.0.jar --server.address=127.0.0.1
```

Posting review comments is off unless both `GITHUB_TOKEN` (least privilege,
pull-request write on one repository) and `GITHUB_REVIEW_ALLOWED_REPOSITORY`
are set. Compose passes `GITHUB_TOKEN` through but not the repository
allowlist; add it deliberately. Model fixes are off unless `LLM_PROVIDER` is
set (`docker compose --profile ollama` starts a local Ollama).

## Configuration

| Setting | Default | Purpose |
| --- | --- | --- |
| `GITHUB_WEBHOOK_SECRET` | empty (all deliveries rejected) | HMAC key |
| `REVIEWER_REPLAY_DIR` | `/var/lib/reviewer/replay` | replay reservations |
| `reviewer.maxSourceBytes` | 4 MiB (request body is capped at 1 MiB) | parser input |
| `reviewer.maxUnitMillis` | 5000 | cross-file analyzer: time per file before falling back |
| `reviewer.maxProjectFiles`, `reviewer.maxProjectBytes` | 10000, 64 MiB | CLI directory scans |

## Monitor

| Signal | Meaning | Suggested alert |
| --- | --- | --- |
| `GET /healthz` | process answers HTTP | failing for 1 minute |
| `GET /readyz` | secret configured and replay store writable | failing for 1 minute |
| `reviewer_webhook_requests_total{status="401"}` | bad signatures | sustained increase |
| `...{status="503"}` | all 4 review permits busy, or replay store unavailable | above 1% of requests |
| `...{status="500"}`, `{status="502"}` | review or GitHub post failed | any increase |
| `reviewer_partial_analyses_total` | a result was incomplete | review the trend |
| `reviewer_github_posts_total{result="UNKNOWN"}` | a comment may or may not exist | any increase |
| `reviewer_jvm_heap_used_bytes` | heap use | above 85% of max for 10 minutes |

`/metrics` and the health endpoints are unauthenticated: the proxy must not
publish them. Counters reset on restart. Logs are ECS JSON on stdout and
contain status, duration and error class, never source or secrets. Compose
keeps 5 files of 10 MB; ship them elsewhere if you need longer retention.
Docker restarts an exited process but does not restart an unhealthy one.

## Recover

| Symptom | Action |
| --- | --- |
| `/readyz` shows `webhookSecretConfigured: false` | set the secret and recreate the container |
| `replayStoreWritable: false` | check the volume mount, free space and ownership (UID 10001) |
| 409 for a delivery that was never processed | the process died mid-review; wait 10 minutes, then redeliver |
| Out-of-memory exit | the container restarts by itself; find the delivery size in logs before raising `mem_limit` |

A 500 or 502 releases the replay reservation, so redelivery works. A process
kill does not. A GitHub request that timed out keeps the reservation, because
the comment may already exist; check the pull request before doing anything.

## Back up

The only state is the replay volume, and its entries expire after 10 minutes.
Losing it allows a captured delivery to be replayed once. If the volume is lost
or rolled back, rotate the webhook secret.

## Upgrade and roll back

Build each release under its own version and keep the previous image:

```sh
REVIEWER_VERSION=1.3.0 docker compose up -d --build      # upgrade
REVIEWER_VERSION=1.2.0 docker compose up -d --no-build   # roll back
curl -fsS http://127.0.0.1:8080/readyz
```

Keep the replay volume in both directions (`docker compose down -v` deletes
it). Verify with a signed test delivery after either step.

Base images are pinned by digest and CI actions by commit. Refresh them on a
schedule, then rerun the container test and a vulnerability scan.
