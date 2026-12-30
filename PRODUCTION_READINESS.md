# Release status (2026-12-28)

**2026-12-29:** merged with the v1.1.0 code line (293 tests, container test
10/10). The two-hour memory test passed for the Java process (see
EVALUATION_REPORT.md); total container memory was still rising slowly at the
end and needs a longer or instrumented run. Items below were written before the
merge.

**Verdict: not ready for production.** The accuracy requirement (85% precision
and recall) is not met on independent data, and hosted CI has not run.

Acceptable use today: an advisory reviewer on one private instance, where a
person checks every lead and a clean result is never treated as proof. Do not
use it to block merges or as the only security review.

| Gate | Status | Evidence |
| --- | --- | --- |
| Build and tests | PASS | 121 tests, 0 failures, including the 61 earlier ones unchanged |
| Accuracy, OWASP held out | PASS | precision 88.2%, recall 100%, F1 93.7% |
| Accuracy, independent (Juliet) | **FAIL** | first run: precision 70.9%, recall 92.3%, F1 80.2% |
| Accuracy on real projects | UNVERIFIED | no labelled real-world set |
| Hardcoded-credential rule | UNVERIFIED | no labelled measurement; known false positives |
| Bounded resources | PASS | JDK sources, 14,669 files, peak 1,008 MiB under `-Xmx1536m`; adversarial input tests |
| Coverage on large code | **FAIL** | 548 partial-analysis reasons on the JDK; Elasticsearch takes 71 minutes |
| Authentication and replay | PASS | HMAC, 40 concurrent copies accepted once, survives kill and restart |
| Failure recovery | PASS | failed GitHub post can be redelivered (tested against a local double) |
| Sustained reliability | PASS | 30 min, 20,524 requests, 0 unexpected, p99 45 ms, 1.1% busy (503); memory still rising at 190 MiB when it ended |
| Container hardening (local, arm64) | PASS | uid 10001, read-only root, no capabilities, pinned bases |
| Dependency and image scan | PASS | OSV: 50 packages, no match; Docker Scout: no match. Point in time |
| Upgrade and rollback | PASS | rehearsed with Compose; replay history kept |
| CI, local | PASS | actionlint; `mvn verify` on JDK 21 Linux; audit and container scripts run locally |
| CI, hosted | UNVERIFIED | never run; the branch is not pushed |
| Merge with `origin/main` | UNVERIFIED | 52 remote commits not included; 11 files changed on both sides |
| amd64 image | UNVERIFIED | not built |
| Real GitHub integration | UNVERIFIED | no live GitHub call; the service does not fetch source from GitHub |
| Deployment behind TLS proxy | UNVERIFIED | not deployed |
| External monitoring and alerting | UNVERIFIED | metrics and thresholds documented, nothing connected |
| Licensing | **FAIL** | the repository has no `LICENSE` file; dependency licenses not reviewed |

Latest measurements: [final verification](evaluation/FINAL_VERIFICATION.md).

An earlier soak run reported 2 unexpected responses, both
replays accepted just after the 10-minute retention window, which is documented
behaviour that the test had not allowed for
(`evaluation/soak_result_first_run.json`).

## Needs the owner

1. Decide how to treat public methods that build SQL from a parameter. Keeping
   them (current) protects library code; a closed-world mode would cut Juliet
   false positives but hide flaws from unknown callers.
2. Label a sample of findings from your own projects. This is the only way to
   measure real-world accuracy.
3. Choose a license.
4. Reconcile the branch with `origin/main`, review, push, then confirm the hosted CI run.
5. Provide a test repository, least-privilege token and webhook secret if
   GitHub posting is wanted. Fetching source from GitHub is not implemented.
6. Choose a host, TLS proxy, monitoring destination and on-call owner.
