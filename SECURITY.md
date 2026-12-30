# Security policy

Report suspected vulnerabilities privately to the repository owner using the
host's private vulnerability reporting feature when enabled. Include the
affected revision, observed impact and a minimal description with credentials
removed. Keep public issues limited to disclosure coordination.

## Trust boundaries

The scanner treats checked-out source and AI responses as untrusted. Local
file scans enforce a source size limit, reject symlinks at the final path
component and decode UTF-8 strictly. Use an isolated workspace without access
to unrelated secrets. Aggregate evaluation JSON is suitable for review.
Source-derived diagnostics and downloaded fixtures should stay private.

The webhook requires a configured HMAC secret, uses bounded body reads and
limits concurrent processing. The expected application input is an authenticated
custom payload containing Java source. It does not acquire source automatically
from an ordinary GitHub event. Outbound posting additionally needs an explicit
repository allowlist value and dedicated token. Restrict ingress, isolate
tenant workloads and keep the optional outbound operation disabled until
authorization and replay safeguards are verified.

No model is called unless `LLM_PROVIDER` is set. When it is, the flagged
snippet of a non-credential finding is sent to that provider (Ollama, or
Anthropic's API); a snippet can contain literals from the line, so leave it
unset for sensitive code. Credential findings are never sent and their literals
are redacted. Model text is advisory. The reviewer does not execute scanned code or apply model
responses. Review leads are hypotheses, including high-confidence leads. No finding does
not mean the code is safe: check `analysisComplete` and the CLI's partial
analysis warnings.

`/healthz`, `/readyz` and `/metrics` are unauthenticated and must stay private.
Error responses carry no stack traces, messages or submitted source. The GitHub
token is only sent over HTTPS (plain HTTP is accepted for loopback test doubles).

The current OSV query returned no matches for 50 resolved Maven coordinates. Consult the readiness
report before making the service available. Current OSV checks cover resolved
Maven coordinates. They do not establish reachability, review every license,
or check container base images.

The webhook reserves each authenticated body signature on durable storage before
processing. Reservations expire after ten minutes; the store holds at most
10,000 unexpired entries and fails closed if storage is unavailable or full.
Identical signed bodies receive 409 during that window, even if they are
legitimate separate deliveries. After expiry, an old signed body can be replayed.
An internal review failure (500) or a definite GitHub rejection (502) releases
the reservation so the delivery can be retried. A killed process, or a GitHub
request with an unknown outcome, keeps it until expiry. This is not
exactly-once processing.

Use a private persistent local filesystem that supports advisory file locks,
atomic creation and directory fsync. All processes sharing a store must use the
same directory and filesystem locking; distributed or network filesystems and
multi-host deployments have not been verified. Protect the volume from
untrusted writes and ensure a reliable system clock. Loss or rollback of the
volume also loses replay history.
