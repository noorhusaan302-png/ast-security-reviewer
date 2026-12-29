# AST reviewer implementation report

Merged with the v1.1.0 code line on 2026-12-29. Statements below about the
rules, tests and behaviour describe the branch before the merge.

> Historical log. The lexical `LocalSqlFlow` engine described below was replaced by
> `analysis/SqlFlowAnalyzer`. Current results are in [the evaluation report](EVALUATION_REPORT.md)
> and [release status](PRODUCTION_READINESS.md).

## Changes and fixes

- `SourceParser` uses an isolated JavaParser configured for Java 21 by default,
  with `reviewer.java.level` override and Unicode escape preprocessing. The
  batch scanner catches errors per file and records detailed diagnostics.
- Literal CRITICAL severities were replaced with INFO/LOW/MEDIUM heuristic
  labels. Constant-only SQL concatenation is skipped; dynamic execute-like
  calls remain review leads. Credential finding evidence is redacted and
  likely metadata names receive INFO. These are not data-flow-based risk
  assessments; substantial false positives and false negatives remain.
- The review flow no longer sends source to an LLM or represents syntax
  parsing as a validated security fix. It returns generic review guidance and
  `isValid=false`. The experimental Ollama client rejects credential-rule
  input, has a response timeout and checks for a nonempty response; the
  current review flow does not call it. Empty model output is not valid Java.
- The webhook response omits source snippets. Existing webhook integration
  can still post review comments if the service is deployed and configured;
  no deployment or posting was performed here.

Modified tracked files: `README.md`, controller `WebhookController.java`,
engine `FixValidator.java`, `Main.java`, `OllamaClient.java`, service
`ReviewService.java`, and both visitor files. New implementation and tests:
`engine/SourceParser.java` and `src/test/java/com/reviewer/RegressionTest.java`.
Evaluation scripts, result logs and reports are local under `evaluation/`.

## Tests and evaluation

`mvn test` passed 22 tests, including nine regression tests for Java 21 syntax,
Unicode preprocessing, parse diagnostics, redaction, detection and safe
remediation behavior. To reproduce the same-revision 20-repository scan, see
`EVALUATION_REPORT.md`. Parsed files rose from 81,708/95,957 (85.15%) to
95,184/95,957 (99.19%); 773 still failed. Findings rose from 625 to 974 as
coverage changed. The new labels were 818 MEDIUM, 82 INFO and 74 LOW. Sum of
per-repository scan times was 949.22 seconds versus 1,348.30 seconds for the
baseline, but concurrent load and retry conditions differ. These figures do
not establish a speedup or detection accuracy. The report contains per-repo
results, failure logs and a 54-finding manual review.

## Remaining limitations and publication readiness

SQL receiver types and untrusted data flow are not resolved; the rule can
flag non-SQL methods and miss queries assembled outside a call. Secret matching
still flags metadata and examples and can miss real secrets. Severity is a
rough rule label, not a verified risk rating. The 54-case manual sample found
44 false positives, 10 uncertain cases and no confirmed vulnerabilities; it
is not representative and does not measure false negatives. The remaining 773
parse failures need classification and language-level support beyond Java 21.
The batch tool records diagnostics but does not discover per-repository build
configuration automatically. Syntax validation is not semantic verification,
and automated AI remediation is disabled in the current review flow. Docker
was unavailable for runtime validation. Dependencies were inspected, but no
unnecessary dependency was removed without an isolated compatibility check.

This is suitable to present as an experimental static-analysis prototype with
measured results and explicit limitations. It is not ready to claim reliable
security detection, verified AI remediation, production readiness, or a known
accuracy rate. Before broader use, add type resolution and taint analysis,
validate on a labelled representative corpus, harden the webhook and its
external posting behavior, classify remaining parse failures, and test the
Docker deployment.

## Portfolio iteration

The parser now uses JavaParser 3.28.2. It retries on the Java 22 language level
only for a reserved-underscore diagnostic under the implicit Java 21 default.
An explicitly requested level is enforced. Unicode preprocessing and file-level
failure handling remain enabled.

The generic SQL rule now asks for an SQL-looking literal prefix before
classifying an `execute` call. It retains dynamic JDBC-looking calls for review
and emits a summary without the original expression. The credential rule
recognizes specific literal metadata values and placeholders and reduces
severity in fixture paths. Credential-looking values still generate redacted
leads. The four new tests cover the language retry, safe and unsafe JDBC
patterns selected independently of corpus findings, a generic executor call,
and placeholder versus credential handling. Maven passed 27 tests, including the loopback model-client test. These
fixtures are authored controls and do not establish population accuracy.

The normal review path uses deterministic guidance. The optional model client sends only a fixed SQL topic prompt and rejects malformed response fields. A loopback HTTP test verified that the submitted source marker was absent from the request. Its output is advisory and remains outside the normal review flow. Semantic patch validation remains open. The parser update is the only dependency change.
The new CI workflow runs Maven tests and its YAML parsed locally. Hosted CI
has not run. Changed files include `pom.xml`, `SourceParser.java`, both visitor
classes, the test classes, evaluation runner, README, reports, guide,
`.gitignore` and `.github/workflows/test.yml`.

### Resume wording

- Improved Java parsing in an AST reviewer and compared file coverage across
  20 public repositories at matching revisions. Added regression tests for
  language compatibility, redaction and rule behavior.
- Measured false positives through documented manual inspection and refined
  heuristic SQL and credential rules with positive and negative controls.

### GitHub readiness checklist

- [x] Local tests and documented reproduction commands.
- [x] Architecture diagram, developer guide and case-by-case evaluation notes.
- [x] Ignore generated samples, parser diagnostics and local environment files.
- [ ] Inspect all staged files and history with a dedicated secret scanner.
- [ ] Run hosted CI and validate Docker and webhook integration.
- [ ] Improve symbol and data-flow analysis, independently label a larger
  corpus and verify safe remediation before making security efficacy claims.

The repository can support an internship discussion about controlled
evaluation, parser compatibility and false-positive trade-offs. Present it as
a prototype and discuss which findings required manual confirmation.

The portfolio rescan finished with 95,911 of 95,957 files parsed, leaving 46
diagnostics and 866 review leads. Sixteen of the 44 previously reviewed false
positives were absent under the same path, line and rule. Twenty-eight were
retained. Two previously uncertain leads were also absent. The evaluation
report gives the detailed comparison and commands.

A limited local check found no files matching common GitHub token prefixes
or private-key PEM headers in the authored working files, and no HTTP user
information in the configured remote URLs. This did not scan all history or
downloaded corpus material. No hosted services were changed.

## Production engineering iteration

Scoped SQL analysis now tracks simple local aliases, assignments, constant
concatenations and typed servlet request sources into typed JDBC sinks.
Unsupported branches can invalidate facts. CWE-89 and CWE-798 accompany
severity and confidence labels in findings. This is lexical analysis, with
no cross-file type solver or interprocedural path proof.

The parser retries flexible constructor bodies at Java 25, bounds UTF-8
reads and rejects symlinks in the final file component. The webhook fixed a
fail-open configuration, bounds its request and concurrency, and limits
posting to a configured repository and valid commit. Packaged JAR smoke
checks passed for health, unsigned rejection, signed redaction and size
limits. A model privacy test verifies that a source comment does not reach
the fixed advisory prompt. Model-generated text remains advisory.

Maven verify passed **33 tests**. The same-revision rescan reached 95,935
parsed files of 95,957. The independent labelled SQL evaluation reported
166 true positives, 142 false positives, 106 false negatives and 90 true
negatives. See EVALUATION_REPORT.md for timings and limitations.

Spring Boot moved from 3.3.4 to 3.5.16, with Tomcat 10.1.63 and Jackson BOM
2.21.10. The original embedded Tomcat 10.1.30 fell in the advisory range for
[CVE-2025-24813](https://github.com/advisories/GHSA-83qj-6fr2-vhqg).
The patched resolved tree had 43 queried Maven coordinates and matches for
five package versions. Reachability was not assessed. See
`evaluation/dependency_audit_patched.json` for unresolved advisory IDs.
The scoped history search found private-key markers in historical evaluation
fixture files. Their provenance and publication safety need separate review.
No assertions about key validity were made.

Changed areas include `SourceParser`, `LocalSqlFlow`, finding and visitor
types, webhook/HMAC/posting services, health controller, regression tests,
Maven config, evaluator and audit scripts, Compose, Dockerfile, CI, ignore
rules and project documentation. Docker and hosted CI remain unverified.

Suggested resume wording:
- Built lexical Java data-flow analysis for JDBC and evaluated file-level
  detection against 504 labelled OWASP SQL cases, reporting precision,
  recall, and error cases.
- Improved source parsing coverage to 95,935 of 95,957 files on 20 pinned
  repositories and added bounded input handling and authenticated webhook
  regression checks.

## Docker verification iteration

Docker Engine 29.10.2 reports arm64 and Compose 5.8.1 successfully validated
both projects' Compose files. A same-revision 20-repository rescan and image
build were started. The OWASP SQL rerun for the current compiled code parsed
504 cases and retained 166 true positives, 142 false positives, 106 false
negatives and 90 true negatives. This change flags unresolved typed JDBC
arguments at low confidence instead of silently dropping them. The local Maven
test suite passed. Full repository and container results require completion and
verification of those runs.

An isolated Spring Boot 4.1.4 migration passed 33 tests and packaged-JAR
health, unsigned rejection, signed review and source-redaction smoke checks.
The OSV query for its 50 resolved Maven coordinates returned no matches on
the run date. This is a point-in-time dependency check, not proof that the
application is free of vulnerabilities. Boot 3.5.16's open-source line ended
with that release, according to the Spring release announcement
https://spring.io/blog/2026/06/25/spring-boot-3-5-16-available-now/ .

The current Spring Boot 4.1.4 image built for ARM64 and passed local container
health, signed and unsigned webhook and redaction smoke checks. Docker Compose
reported healthy. The application ran as UID 10001 with a read-only root,
768 MiB memory limit and two CPUs, and stopped cleanly. The ARM64 Linux builder
container passed all 33 Maven tests. Hosted CI and image vulnerability scans
remain unverified.

The 20-repository rerun completed 17 scans; Ghidra, Elasticsearch and
LeetCodeAnimation timed out on clone twice. The independently selected NIST
Juliet mixed-case probe and its limits are documented in the evaluation.

Docker Scout reported 32 advisory results in the Boot 4 ARM64 runtime image
on the scan date, including 13 marked error by SARIF severity.
The full report is `evaluation/docker_scout_boot4.sarif`. Scanner severity
is not an assessment that the application's execution path is affected.
Image dependency triage and a patched base image remain release blockers.


A subsequent ARM64 runtime image rebuilt with `apk upgrade --no-cache`
passed local health, signature and source-redaction smoke checks as UID
10001 with a read-only root. Docker Scout reported 11 advisory results,
four marked error, down from 32 in the earlier image scan. The advisory
matches remain a release blocker pending vendor-status and reachability
triage.

## Latest image investigation

The 11 Alpine-based image results cover BusyBox, musl, SQLite and coreutils.
A local Ubuntu-based JRE image built and passed its health probe. Docker
Scout reported seven Go standard-library advisories at /usr/bin/pebble.
A second trial image omitted that executable and passed its health probe,
but Scout still reported the seven findings against the lower image layer.
This trial has not replaced the project Dockerfile. Advisory reachability,
base image selection and a clean final scan remain open.

## Replay guard follow-up

A bounded, in-memory ten-minute duplicate-signature guard now runs after
signature verification. A unit test covers duplicate rejection and expiry.
A local packaged-JAR smoke check passed invalid-signature rejection, a signed
review with source redaction, and duplicate rejection. The guard is
process-local, does not survive restart, and is not shared across replicas.
It reserves the signature before processing and releases it on a returned
server error, allowing a later retry. These limits prevent
treating it as durable exactly-once delivery.

A fresh Ubuntu 24.04 runtime trial copied the JRE from the Temurin image and
installed only the runtime packages needed for TLS, health checks and native
libraries. Its local container passed health, unsigned rejection, signed source
redaction and duplicate rejection as UID 10001 with a read-only root. Docker
Scout reported 34 advisory results, including one error-level result, compared
with 11 on the existing Alpine runtime. The trial was not adopted. Results
remain a release blocker and no claim about advisory reachability is made.


## Latest scan and container trial

The pinned 20-repository scan used the snapshot preceding the subsequent map-update fix: 95,957 Java files, 95,927 parsed, 30 errors and 919 review leads. A ConcurrentModificationException identified in that scan was reproduced with a regression test and fixed; the complete corpus has not been rerun after that fix. Maven verify passed 38 tests. OWASP SQL results remained 166 TP, 142 FP, 106 FN, 90 TN (precision 53.9%, recall 61.0%, F1 57.2%). The experimental distroless image passed runtime checks but its complete-image Docker Scout scan reported 22 advisories, five high; it was not adopted. The Alpine image scan reported 11 advisories, four high. Neither scan establishes exploitability or production readiness.


The local method summary now carries known argument types to callee parameters, allowing a servlet source inside a simple one-expression helper to be recognized. A regression test covers this path; Maven verify passed 39 tests. This remains bounded intraclass analysis, not full symbol resolution or general interprocedural taint analysis. OWASP and corpus results above precede this change and have not been rerun.
