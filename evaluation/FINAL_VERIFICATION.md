# Final verification (2026-12-28)

Code under test: commit `fb56af1` on branch `production-readiness-2026-12`.
Nothing was pushed, merged or deployed.

## Regression

| Check | Result |
| --- | --- |
| `mvn clean verify`, local JDK | 121 tests, 0 failures, 0 errors |
| `mvn verify`, JDK 21 in Linux | 121 tests, 0 failures, 0 errors |
| `evaluation/container_test.sh` | 10 of 10 checks passed |

## 30-minute soak (`evaluation/soak_result.json`)

20,524 requests, 0 unexpected responses, one container restart, no
out-of-memory kill. Latency p50 25 ms, p95 37 ms, p99 45 ms. Statuses: 200
16,228; 400 1,022; 401 1,007; 409 1,017; 413 1,027; 503 223 (1.1%, busy).
Memory 162 to 190 MiB. It was still rising when the run ended (158 to 190 MiB
in the 15 minutes after the restart), so a slow leak is not ruled out. The
soak ran while the repository scan below used the same machine.

## Repository scan (`evaluation/repository_scan_final.json`)

There are **20** pinned repositories, not 40: `evaluation/results` holds one
`.json` and one `.tsv` file for each. All 20 were rescanned with the command
line tool.

| Measure | Result |
| --- | ---: |
| Repositories finished / crashed | 20 / 0 |
| Java files | 95,957 |
| Files that failed to parse | 19, in 4 repositories |
| Files not readable as UTF-8 | 3, in 1 repository |
| Files only partly analyzed | 4,648 (4.8%) |
| Warnings | **2,659** (1,829 SQL, 830 credential) |
| Warnings by severity | 473 MEDIUM, 1,749 LOW, 437 INFO |
| Duplicate type name diagnostics (not counted as warnings) | 4,089 |
| Peak memory / summed scan time | 1,056 MiB / 4,846 s (Elasticsearch 4,184 s) |

Parse failures: RxJava 7, Elasticsearch 5, interviews 5, DBeaver 2. The three
encoding failures are in LeetCodeAnimation. No warning count says anything
about accuracy.

## JDK stress test and exit code 144

Exit 144 appeared three times: two JDK scans and one soak run. Each followed
within seconds of a `pkill` issued during development (to stop a scan that was
too slow, to restart with a speed fix, and to restart the soak on a newer
image). They were deliberate stops, not crashes.

A separate, earlier JDK run did fail for real: exit 1,
`OutOfMemoryError` at `-Xmx1536m`. It was fixed by sharing parsed files and
limiting how many one analysis may hold. Later runs on 14,669 files finished
with exit 0; the last, on the committed analyzer (checksums in
`analyzer_final.sha256`), took 501 s with a 1,008 MiB peak and 2 parse errors.

## Manual review sample

`evaluation/manual_review_50.md` holds 50 warnings drawn uniformly at random
(seed: the commit hash) from the 2,659: 35 SQL and 15 credential; 38 are from
Elasticsearch. Nothing has been judged. Redaction is automatic and not
guaranteed complete. The file is deliberately not committed because it
contains third-party code under several licences.

## Remaining limitations

- Independent precision is 70.9% on Juliet, below the 85% target. Accuracy on
  real code is unmeasured until the sample is reviewed, and a sample of
  warnings can estimate precision only, never recall.
- 4.8% of repository files were only partly analyzed and may hide flaws.
- Very large projects are slow.
- Local `main` is 1 commit ahead of and 52 behind `origin/main` (b717316), and
  11 files changed on both sides. This branch has not been reconciled with it,
  and no result here covers the merged code.
- Hosted CI, an amd64 image, real GitHub posting and deployment are unverified.
- There is no `LICENSE` file.
