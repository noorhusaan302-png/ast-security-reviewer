# Automated AST Security Reviewer & AI Remediation Engine

<p align="center">
  <img src="https://img.shields.io/badge/Java-21-ED8B00?style=for-the-badge&logo=openjdk&logoColor=white" />
  <img src="https://img.shields.io/badge/Spring_Boot-4.1.4-6DB33F?style=for-the-badge&logo=springboot&logoColor=white" />
  <img src="https://img.shields.io/badge/Ollama-Qwen_2.5_Coder_1.5B-black?style=for-the-badge&logo=ollama&logoColor=white" />
  <img src="https://img.shields.io/badge/Docker-Enabled-2496ED?style=for-the-badge&logo=docker&logoColor=white" />
  <img src="https://img.shields.io/badge/Security-HMAC--SHA256-red?style=for-the-badge" />
</p>

## Try it in 2 minutes

Scan any Java repo on GitHub for SQL injection and hardcoded secrets. No install, no AI model, free.

1. In your repo, create a file at `.github/workflows/security-scan.yml`
2. Paste this in and commit:

   ```yaml
   name: Security scan
   on: [push, pull_request]
   jobs:
     scan:
       runs-on: ubuntu-latest
       steps:
         - uses: actions/checkout@v5
         - uses: noorhusaan302-png/ast-security-reviewer@v1.1.0
   ```

3. Open the **Actions** tab. Any finding shows the file, the line and the problem, and it's marked right on your pull request.

Found something wrong, or a false alarm? [Open an issue](https://github.com/noorhusaan302-png/ast-security-reviewer/issues). Feedback helps a lot.

---

A static review tool for Java. It parses source with **JavaParser**, follows user input through each file with data-flow rules (SQL injection, command injection, path traversal, weak cryptography) and flags hardcoded credentials. It runs as a command line scanner, a GitHub Action, or a webhook service that posts review comments.

No model is used unless you set `LLM_PROVIDER`. Without it the tool gives fixed guidance per rule and no source code leaves the process. Findings are leads for a person to check; no finding does not mean the code is safe.

---

## Use It as a GitHub Action

Add the scanner to any Java repository. It runs on every pull request, needs no AI model, and marks each finding on the exact line in the PR.

Create `.github/workflows/security-scan.yml`:

```yaml
name: Security scan
on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: noorhusaan302-png/ast-security-reviewer@v1.1.0
```

| Input | Default | Meaning |
| :--- | :--- | :--- |
| `path` | `.` | File or folder to scan |
| `fail-on-findings` | `true` | Fail the job when something is found |
| `include-tests` | `false` | Also scan test folders (skipped by default, since test code is full of fake secrets) |

The action sets up Java 21 for its own step, so it also changes the Java version for any later steps in the same job.

You can run the same scan locally:

```bash
mvn -q -DskipTests package
java -cp target/ast-reviewer-1.2.0.jar -Dloader.main=com.reviewer.cli.ScanCli \
  org.springframework.boot.loader.launch.PropertiesLauncher path/to/your/project
```

The scan only detects. The AI fix suggestions come from the webhook server described below.

---

## How Accurate Is It?

Measured, not guessed. A manual workflow (`.github/workflows/survey.yml`) runs the scanner on 31 open-source Java projects (27,552 files) and on the OWASP Benchmark, which ships an answer key.

**Hardcoded secrets: 83% fewer flags after tuning**

| | Flags across 31 projects |
| :--- | :--- |
| v1.0.0 | 156 |
| v1.1.0 | 27 |

Almost all of the 129 removed flags were names of secrets, not secrets: config keys (`"ssl.key.password"`), header names (`"X-Auth-Token"`), error messages, file paths, placeholders and regexes. In the 29 projects that are not security-training apps, 9 flags remain. Six are real hardcoded values (default passwords and a private key in h2, druid and kafka test fixtures) and three are still false alarms.

**SQL injection**

Measured on the current code. The project has two SQL analyzers: the rules used by the scanner, action and webhook, and a cross-file analyzer used when `Main` is pointed at a folder.

| Data set | Analyzer | Caught | Missed | False alarms | Precision | Recall |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| OWASP Benchmark 1.2 (504 files) | scanner rules | 272 | 0 | 0 | 100% | 100% |
| | cross-file | 272 | 0 | 35 | 88.6% | 100% |
| NIST Juliet CWE-89 (8,340 flows) | scanner rules | 735 | 1,485 | 405 | 64.5% | 33.1% |
| | cross-file | 2,160 | 60 | 780 | 73.5% | 97.3% |
| `eval/corpus` (285 files) | scanner rules | 94 | 1 | 0 | 100% | 98.9% |
| | cross-file | 95 | 0 | 3 | 96.9% | 100% |

Do not read these as expected accuracy on your code:

- **The scanner rules were developed against OWASP and `eval/corpus`**, so those rows show what they were built to handle. Juliet, where recall is 33%, is the closer estimate for code they have not seen, especially flows that cross files.
- **The cross-file analyzer was developed against OWASP (even-numbered cases) and Juliet.** Its independent results are the OWASP held-out half (88.2% / 100%), its first Juliet run (70.9% / 92.3%) and its first run on `eval/corpus` (96.9% / 100%).

Reproduce with `evaluation/score.py` (`--scanner ScanRules` for the scanner rules).

**Hardcoded secrets on the labelled corpus**

`eval/corpus` holds 285 small Java files written for this project, labelled in `eval/corpus/labels.json`. A finding counts only when rule and line both match.

| Real | Caught | Missed | False alarms | Precision | Recall |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 84 | 38 | 46 | 11 | 77.6% | 45.2% |

The survey counts above were taken with v1.1.0. The secret filter has since been loosened slightly (hyphenated literals in ordinary variables are reported again) and the survey has not been rerun.

Reproduce: `eval/run.sh` (no model needed).

**Fix quality with Claude** (measured with v1.1.0, not rerun since)

The same corpus measures the fix step. For each of the 99 caught vulnerabilities the model gets the file and the finding and must return the whole corrected file. A fix passes only if all of these hold, checked by code and not by a person:

1. the rewritten file parses and compiles (`javac`, JDK classes only)
2. scanning it again no longer reports the original finding
3. the scan reports nothing new

A stricter result is also recorded, because the scanner can be dodged without fixing anything. It also needs every class and method to still exist, no callable method to change its parameters, return type or thrown exceptions, the values that flowed into the query to still be used, the secret value to be gone from the file, and one dynamic SQL call fewer than before when `prepareStatement`, `addBatch` and similar calls are also checked. These rules were fixed before the runs below.

Each model was run three times on all 99 findings (December 2026).

| | Claude Haiku 5.5 | Claude Sonnet 5.5 | Claude Opus 5.5 | Local (`qwen2.5-coder:1.5b`) |
| :--- | ---: | ---: | ---: | ---: |
| Fixes passing, mean of 3 runs | 97.0% | 96.3% | 95.6% | not run yet |
| Lowest and highest run | 97.0% to 97.0% | 96.0% to 97.0% | 94.9% to 96.0% | not run yet |
| 95% interval | 91.5% to 99.0% | 90.5% to 98.6% | 89.6% to 98.2% | not run yet |
| SQL injection, all runs | 174 of 183 | 173 of 183 | 173 of 183 | not run yet |
| Hardcoded secret, all runs | 114 of 114 | 113 of 114 | 111 of 114 | not run yet |
| Fixed in all 3 runs | 96 of 99 | 94 of 99 | 94 of 99 | not run yet |
| Passing the stricter check, mean of 3 runs | 88.9% | 89.9% | 88.9% | not run yet |
| Method signatures kept | 296 of 297 | 297 of 297 | 297 of 297 | not run yet |
| Median time per fix | 2.3 s | 3.4 s | 4.5 s | not run yet |
| Cost per fix | $0.0003 | $0.006 | $0.012 | $0 (runs locally) |
| Cost of all 297 requests | $0.10 | $1.74 | $3.70 | $0 |

The interval is a Wilson interval that counts each finding once, because three runs on the same finding are not independent. Cost is the API's reported token usage times the list price on the [pricing page](https://platform.claude.com/docs/en/about-claude/pricing) (per million input and output tokens: $0.10 and $0.50 for Haiku 5.5, $2 and $10 for Sonnet 5.5, $4 and $20 for Opus 5.5). Requests ran four at a time.

Read these numbers with care:

- **The three models are not distinguishable here.** They differ by one to three findings and the intervals overlap almost completely. This is not a ranking.
- **Passing means the scanner is satisfied and the file compiles.** It does not prove the code is secure or that it behaves the same. Nothing was executed against a database.
- **Nearly all failures are cases the scanner cannot judge**, not clearly bad fixes. When the injected value is a table or column name, a `?` placeholder cannot be used, so the models validate the name against a pattern or an allowlist and then concatenate it. The scanner still sees a concatenation and reports it. One default-password fix replaced the password with its SHA-256 hash in a constant, which the secret rule still flags.
- **The stricter check is conservative in the same way.** The fixes it rejected that were read by hand were validated identifiers (as above), an `IN (?, ?, ?)` list built with `Collections.nCopies`, and a private helper that was no longer needed and had been removed. One Haiku fix really did change a public constructor from `Statement` to `Connection`.
- **Only caught findings are fixed.** The 80 vulnerabilities the scanner missed never reach the fix step, so about 54% of all labelled vulnerabilities end up fixed (96 of 179 for Haiku).
- **The prompt asks the model to keep every method signature.** In an earlier, smaller run without that sentence, Haiku changed a parameter type in 4 of 13 SQL fixes.

**Fix quality on the OWASP Benchmark**

With v1.1.0 the same fix step was run on the 94 OWASP Benchmark test cases where the SQL rule correctly flags a real injection (the 94 of 272 in the table further up), using the benchmark's own answer key.

| | Claude Haiku 5.5 | Claude Sonnet 5.5 | Claude Opus 5.5 |
| :--- | ---: | ---: | ---: |
| Runs | 3 | 1 | 1 |
| Fixes passing | 282 of 282 | 94 of 94 | 94 of 94 |
| 95% interval | 96.1% to 100% | 96.1% to 100% | 96.1% to 100% |
| Passing the stricter check | 282 of 282 | 94 of 94 | 94 of 94 |
| Method signatures kept | 282 of 282 | 94 of 94 | 94 of 94 |
| Median time per fix | 7.3 s | 8.8 s | 10.4 s |
| Cost per fix | $0.0012 | $0.020 | $0.036 |

These files are servlets that need the benchmark's own classpath, which was not available, so **the fixes were parsed but not compiled or run**. A fix that calls a method that does not exist would still pass. The four fixes read by hand were real `PreparedStatement` rewrites using helper methods that do exist in the benchmark. These 94 are also the easy third of the benchmark's SQL injections: the ones simple enough for the rule to catch.

**Not measured yet**

- The local model. `eval/run.sh --backend ollama --runs 3` fills in that column.
- Behaviour. No fix was executed, so "returns the same rows for normal input and no extra rows for an injection string" is untested.

**Running it**

```bash
export ANTHROPIC_API_KEY="your_key"
eval/run.sh --backend anthropic --runs 3 --parallel 4                            # Claude Sonnet 5.5
eval/run.sh --backend anthropic --model claude-haiku-5-5 --runs 3 --parallel 4   # another model
eval/run.sh --backend ollama --runs 3      # local model, needs Ollama running with qwen2.5-coder:1.5b

# OWASP Benchmark (clone it first, results go to a separate folder)
git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava ../BenchmarkJava
eval/run.sh --owasp ../BenchmarkJava --out eval/results/owasp --backend anthropic --parallel 4
```

Each run writes `eval/results/fix-<backend>-<model>-run<n>.json` and rebuilds `eval/results/RESULTS.md` from every result file in that folder, so columns can be produced at different times or on different machines. The rewritten corpus files are kept in `eval/results/patches` so any result can be checked by hand. A run stops before it could spend more than $2.50 (`--max-cost`) or make more than 100 requests (`--max-requests`), so raise both for a full run: three runs of Sonnet 5.5 need about `--max-cost 3 --max-requests 300`. `eval/run.sh --backend mock` runs the whole pipeline with canned answers, for testing only.

---

## Architectural Flow

```text
ScanCli / GitHub Action ─┐
Webhook service ─────────┼─► Rules ──┬─ TaintAnalyzer (SQL, command, path, crypto; one file at a time)
Main (single file) ──────┤           └─ HardcodedSecretVisitor + SecretHeuristics
Evaluation (eval/run.sh) ┘

Main (folder) ─► ProjectIndex ─► FlowSqlVisitor (cross-file SQL) + HardcodedSecretVisitor
```

The webhook (`POST /api/webhook/github`) accepts a signed JSON payload that carries the Java source. It does not fetch code from GitHub. It verifies the HMAC signature (rejecting everything when no secret is set), refuses replays, bounds request size and concurrency, and posts review comments only when a token and an allowed repository are configured. If `LLM_PROVIDER` is set, the flagged snippet of a non-credential finding is sent to that model and the answer is syntax-checked. Health and metrics: `/healthz`, `/readyz`, `/metrics` (keep them private).

---

## Before-and-After Remediation Example

**1. Insecure code detected in a pull request**

The AST visitor inspects variable declarations and method calls and flags dynamic string concatenation inside query execution:

```java
public User findUser(String username) {
    // Flagged by SqlInjectionVisitor
    String query = "SELECT * FROM users WHERE username = '" + username + "'";
    return entityManager.createNativeQuery(query, User.class).getSingleResult();
}
```

**2. Suggested fix (only when `LLM_PROVIDER` is set)**

The engine prompts the configured model, strips markdown formatting, verifies the patch parses cleanly with `StaticJavaParser`, and publishes an inline GitHub suggestion:

```java
public User findUser(String username) {
    String query = "SELECT * FROM users WHERE username = :username";
    return entityManager.createNativeQuery(query, User.class)
        .setParameter("username", username)
        .getSingleResult();
}
```

---

## Key Features

- **Data-flow rules on the syntax tree**, not text matching.
- **Credential detection** that filters out names of secrets and never copies the literal into a finding.
- **Hardened webhook:** signature verification that fails closed, replay protection, size and concurrency limits.
- **Optional model fixes** from a local Ollama instance or Claude, syntax-checked and never applied automatically.

---

## Project Structure

```text
ast-reviewer/
├── src/main/java/com/reviewer/
│   ├── Application.java
│   ├── analysis/                        # Cross-file SQL flow analyzer
│   ├── cli/
│   │   └── ScanCli.java                 # Folder scanner used by the GitHub Action
│   ├── controller/
│   │   └── WebhookController.java       # POST /api/webhook/github handler
│   ├── engine/
│   │   ├── Main.java                    # Single file or folder scan
│   │   ├── ProjectIndex.java            # Cross-file type index
│   │   ├── SourceParser.java            # Size-bounded parsing
│   │   ├── AnthropicClient.java         # Claude client (Messages API), optional
│   │   ├── FixValidator.java            # Code-block extraction and syntax parsing
│   │   ├── LlmClient.java               # What every model backend implements
│   │   ├── LlmClients.java              # Picks the backend from LLM_PROVIDER
│   │   └── OllamaClient.java            # Local LLM client (qwen2.5-coder:1.5b)
│   ├── eval/
│   │   ├── EvalCli.java                 # Evaluation command line (eval/run.sh)
│   │   ├── EvalRunner.java              # Detection scoring and the fix loop
│   │   ├── EvalReport.java              # Results JSON and markdown table
│   │   ├── FixScorer.java               # Automatic pass/fail check for a fix
│   │   ├── MockLlmClient.java           # Canned answers for testing the pipeline
│   │   ├── ModelPricing.java            # Published API prices used for cost
│   │   └── StrictSqlCheck.java          # Second look at SQL calls, used to double-check fixes
│   ├── ops/                             # Metrics
│   ├── taint/                           # Data-flow rules
│   ├── model/
│   │   └── Finding.java                 # Vulnerability metadata model
│   ├── security/
│   │   ├── HmacVerifier.java            # Constant-time HMAC-SHA256 validator
│   │   └── ReplayGuard.java             # Durable replay protection
│   ├── service/
│   │   ├── GitHubClient.java            # GitHub REST API client
│   │   └── ReviewService.java           # Review pipeline coordinator
│   └── visitors/
│       ├── Rules.java                   # Rule registry shared by all entry points
│       ├── FlowSqlVisitor.java          # Rule wrapper for the cross-file analyzer
│       ├── HardcodedSecretVisitor.java  # Sensitive variable initializer detector
│       ├── SecretHeuristics.java        # Filters out names of secrets (config keys, headers, messages)
│       └── SqlInjectionVisitor.java     # Older concatenation-only rule (--legacy-sql)
├── src/test/java/com/reviewer/
│   ├── AstSecurityReviewerTest.java     # Unit and regression suite (more suites alongside)
│   ├── EvalRunnerTest.java              # Evaluation runner, caps and corpus checks
│   ├── FixScorerTest.java               # Fix scoring
│   ├── LlmBackendTest.java              # Claude and Ollama clients against a mock server
│   ├── ScanCliTest.java                 # Folder scanner tests
│   └── SecretNoiseTest.java             # False alarms found in the survey
├── eval/
│   ├── corpus/                          # 285 labelled Java files and labels.json
│   ├── results/                         # Evaluation output
│   └── run.sh                           # Runs the evaluation
├── survey/
│   ├── repos.txt                        # The 31 projects surveyed
│   └── benchmark_score.py               # Scores the SQL rule against OWASP Benchmark
├── action.yml                           # GitHub Action definition
├── Dockerfile                           # Container definition
├── docker-compose.yml                   # Service orchestration
├── pom.xml                              # Build configuration (Java 21, Spring Boot 4.1.4)
└── README.md
```

---

## Build & Run

**Prerequisites:** JDK 21+ and Apache Maven. Ollama is needed only for local model fixes.

```bash
mvn -B verify
java -jar target/ast-reviewer-1.2.0.jar                  # web service; see below for settings
java -cp target/ast-reviewer-1.2.0.jar -Dloader.main=com.reviewer.engine.Main \
  org.springframework.boot.loader.launch.PropertiesLauncher path/to/File.java
```

The service needs `GITHUB_WEBHOOK_SECRET` (without it every delivery is rejected) and a writable replay directory (`REVIEWER_REPLAY_DIR`). `GITHUB_TOKEN` and `GITHUB_REVIEW_ALLOWED_REPOSITORY` are both required before it posts comments.

```bash
export GITHUB_WEBHOOK_SECRET="your_webhook_secret"
docker compose up -d --build                                   # no model
LLM_PROVIDER=ollama docker compose --profile ollama up -d      # with a local model
```

The Compose service listens on `127.0.0.1:8080`. Put a TLS reverse proxy in front of it. See [DEPLOYMENT.md](DEPLOYMENT.md) and [SECURITY.md](SECURITY.md).

---

## Use Claude Instead of a Local Model

Fix suggestions are off until `LLM_PROVIDER` is set. They can come from Ollama or from Claude through the Anthropic Messages API. Detection does not change.

```bash
export LLM_PROVIDER=anthropic
export ANTHROPIC_API_KEY="your_key"
export ANTHROPIC_MODEL="claude-sonnet-5-5"   # optional, this is the default
mvn spring-boot:run
```

| Variable | Default | Meaning |
| :--- | :--- | :--- |
| `LLM_PROVIDER` | unset (no model) | `ollama` or `anthropic`; the evaluation tool defaults to `ollama` |
| `OLLAMA_HOST` | `http://localhost:11434` | Ollama server |
| `ANTHROPIC_API_KEY` | | Required for `anthropic`. Read from the environment only, never logged or written anywhere |
| `ANTHROPIC_MODEL` | `claude-sonnet-5-5` | Any Claude model ID, for example `claude-haiku-5-5` or `claude-opus-5-5` |
| `OLLAMA_MODEL` | `qwen2.5-coder:1.5b` | Local model name |

With `anthropic`, each flagged snippet is sent to Anthropic's API, so the "nothing leaves your machine" property no longer holds, and each request costs money. Prices at the time of writing (December 2026, [pricing page](https://platform.claude.com/docs/en/about-claude/pricing)): Sonnet 5.5 is $2 per million input tokens and $10 per million output tokens, Haiku 5.5 is $0.10 and $0.50, Opus 5.5 is $4 and $20.

---

## Testing

```bash
mvn -B verify                       # 293 tests
sh evaluation/container_test.sh     # builds the image and checks the running container
```

The tests cover the data-flow rules, the cross-file analyzer and its resource limits, secret detection and redaction, the folder scanner, signatures and replay protection, the webhook end to end, the model clients against a local mock server, and the evaluation harness.

---

## Current Scope & Limitations

- **Scanner rules work one file at a time.** Input that arrives through a method or field in another file is missed (Juliet recall 33%).
- **Not followed:** values held in the session, a database or a file; fields of other objects; conditions that are not compile-time constants, apart from a few allowlist checks.
- **Parameters:** a bare `String` parameter counts as user input for SQL only (`--param-sources` changes this), which can flag internal helpers.
- **Secrets missed:** values passed straight into a call, builder, `Map` or array; assigned after declaration; kept inside a URL; split across literals; or stored under names such as `pwd`, `DB_PASS`, `passphrase` or `encryptionKey`.
- **Cross-file analyzer:** no full type resolution; reflection, framework wiring and dynamic dispatch are approximated, and it reports when analysis was partial.
- **Fix validation is syntax only.** It does not compile or test a suggested fix.
- **One service instance.** The replay store is a local directory.

**Known limits from testing (2026-12-29)**

- **Juliet gap:** on the NIST Juliet SQL injection cases, the rules used by the scanner, action and webhook find 33.1% of real flaws (64.5% precision). The cross-file analyzer used for folder scans in `Main` finds 97.3% (73.5% precision). Do not treat a clean scan or webhook result as evidence that no injection exists.
- **Container memory growth:** in a two-hour load test the Java process stayed flat, but total container memory rose steadily from about 236 to 257 MiB and had not levelled off at the end. The cause has not been measured. Watch container memory on long-running deployments.
- **Busy replies:** in the same test, 1.5% of requests (1,199 of 80,976) were answered 503 because all 4 review slots were in use, with 6 concurrent senders. Senders need to retry.

---

## License

Apache License 2.0, see [LICENSE](LICENSE).

---

## Tech Stack

- **Language & framework:** Java 21, Spring Boot 4.1.4
- **AST parsing:** JavaParser
- **Local AI:** Ollama (qwen2.5-coder:1.5b)
- **Optional hosted AI:** Claude via the Anthropic Messages API (`java.net.http`, no SDK)
- **Security:** HMAC-SHA256 (`javax.crypto.Mac`, constant-time `MessageDigest.isEqual`)
- **Deployment & testing:** Docker, Docker Compose, Maven, JUnit
