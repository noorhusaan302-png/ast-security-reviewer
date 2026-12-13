# Automated AST Security Reviewer & AI Remediation Engine

<p align="center">
  <img src="https://img.shields.io/badge/Java-21-ED8B00?style=for-the-badge&logo=openjdk&logoColor=white" />
  <img src="https://img.shields.io/badge/Spring_Boot-3.3.4-6DB33F?style=for-the-badge&logo=springboot&logoColor=white" />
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

An automated static analysis and AI remediation engine for GitHub pull requests. It inspects Java source code with **JavaParser** Abstract Syntax Tree (AST) visitors to detect vulnerabilities deterministically, asks a local LLM (**Qwen 2.5 Coder 1.5B via Ollama**) to suggest a fix, validates that fix, and posts it as an inline review suggestion on the PR.

By default no source code is sent to a third-party AI API. Only the flagged snippet goes to the local model. You can switch the fix step to Claude instead (see [Use Claude Instead of a Local Model](#use-claude-instead-of-a-local-model)).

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
java -cp target/ast-reviewer-1.0.0.jar -Dloader.main=com.reviewer.cli.ScanCli \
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

**SQL injection: weak on the OWASP Benchmark**

| Measure | Result |
| :--- | :--- |
| Real SQL injections caught | 94 of 272 (34.6%) |
| Safe code wrongly flagged | 76 of 232 (32.8%) |
| Precision | 55.3% |
| Benchmark score (caught % minus wrongly flagged %) | +1.8% |

This rule flags string concatenation passed to `execute`, `executeQuery` or `executeUpdate`. It does not track where the data came from, so it cannot tell user input from a constant, and it misses other query APIs. Treat its findings as "look at this line", not as confirmed bugs. Data-flow tracking is the next step.

Reproduce: Actions tab, "Survey open-source repos", Run workflow.

**Both rules on a labelled corpus**

`eval/corpus` holds 285 small Java files written for this project. 176 of them contain 179 labelled vulnerabilities, and 109 have nothing to find (safe look-alikes and plain code). `eval/corpus/labels.json` says which rule should fire on which line. A finding only counts as caught when the rule and the line both match. The labels were written before the scanner was run on the files and were not changed afterwards.

| Rule | Real vulnerabilities | Caught | Missed | False alarms | Precision | Recall |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| SQL injection | 95 | 61 | 34 | 22 | 73.5% | 64.2% |
| Hardcoded secret | 84 | 38 | 46 | 11 | 77.6% | 45.2% |
| **Both** | 179 | 99 | 80 | 33 | 75.0% | 55.3% |

How to read this: 66 of the files are one-off cases. The other 219 come from 73 code shapes (try-with-resources, loops, builders, helper methods, several methods per class, different kinds of secret), each written once and filled in for three different domains. The three copies of a shape are always caught or missed together, so the corpus is closer to 139 independent cases than 285, and the percentages mostly say which shapes the rules cover. The files are also much simpler than the OWASP Benchmark, so do not compare the two tables.

What the rules miss: SQL built in `prepareStatement`, `prepareCall`, `addBatch` or `executeLargeUpdate`, in a helper method, a field, a lambda, `String.join`, `String.concat`, `.formatted` or `.replace`, and secrets passed straight into a call, a builder, a `Map` or an array, assigned after the declaration, kept inside a URL, split across two literals, or stored under names like `pwd`, `DB_PASS`, `passphrase` or `encryptionKey`. What they wrongly flag: constants, numbers, enum names and allowlisted column names concatenated into a query, non-SQL methods called `execute`, and a few names that only mention a secret.

Reproduce: `eval/run.sh` (no model needed).

**Fix quality with Claude**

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

The same fix step was run on the 94 OWASP Benchmark test cases where the SQL rule correctly flags a real injection (the 94 of 272 in the table further up), using the benchmark's own answer key.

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
       GitHub Pull Request Event
                  │
                  ▼  (HMAC-SHA256 Signature Checked)
┌─────────────────────────────────────────────────────────┐
│ Spring Boot Webhook Controller (/api/webhook/github)    │
│                                                         │
│ 1. Cryptographic Handshake                              │
│    └── Verifies X-Hub-Signature-256 with constant-time  │
│        MessageDigest.isEqual to prevent timing attacks  │
│                                                         │
│ 2. Deterministic AST Analysis (JavaParser)              │
│    ├── SqlInjectionVisitor (dynamic string concat)      │
│    └── HardcodedSecretVisitor (suspicious var names +   │
│        string literal initializer inspection)           │
│                                                         │
│ 3. On-Premise AI Patch Synthesis                        │
│    └── Local Ollama Client (qwen2.5-coder:1.5b)         │
│        (No source code sent to third-party AI APIs)     │
│                                                         │
│ 4. In-Memory AST Syntax Validation (FixValidator)       │
│    └── Regex code block extraction + JavaParser check   │
│        (Rejects markdown leakage and malformed syntax)  │
│                                                         │
│ 5. Automated GitHub REST Review Dispatch                │
│    └── Posts inline review suggestions on the PR diff   │
└─────────────────────────────────────────────────────────┘
```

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

**2. Validated AI suggestion**

The engine prompts the local Ollama instance, strips markdown formatting, verifies the patch parses cleanly with `StaticJavaParser`, and publishes an inline GitHub suggestion:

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

- **Deterministic AST scanning:** traverses the syntax tree with JavaParser instead of regex-scanning raw file text.
- **Credential identification:** flags variables named like `password`, `secret`, `token` or `apikey` that are assigned plain string literals.
- **In-memory syntax validation:** `FixValidator` extracts generated code blocks and confirms they form valid Java syntax before anything is posted to GitHub.
- **Constant-time HMAC verification:** `HmacVerifier` validates GitHub's `X-Hub-Signature-256` header with `MessageDigest.isEqual` to avoid timing side channels.
- **No third-party AI data transfer by default:** talks to a local Ollama instance on port `11434`, so code stays on your own infrastructure. Claude is opt-in.

---

## Project Structure

```text
ast-reviewer/
├── src/main/java/com/reviewer/
│   ├── AstSecurityReviewerApplication.java
│   ├── cli/
│   │   └── ScanCli.java                 # Folder scanner used by the GitHub Action
│   ├── controller/
│   │   └── WebhookController.java       # POST /api/webhook/github handler
│   ├── engine/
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
│   ├── model/
│   │   └── Finding.java                 # Vulnerability metadata model
│   ├── security/
│   │   └── HmacVerifier.java            # Constant-time HMAC-SHA256 validator
│   ├── service/
│   │   ├── GitHubClient.java            # GitHub REST API client
│   │   └── ReviewService.java           # Review pipeline coordinator
│   └── visitors/
│       ├── HardcodedSecretVisitor.java  # Sensitive variable initializer detector
│       ├── SecretHeuristics.java        # Filters out names of secrets (config keys, headers, messages)
│       └── SqlInjectionVisitor.java     # Dynamic SQL concatenation detector
├── src/test/java/com/reviewer/
│   ├── AstSecurityReviewerTest.java     # 37-case unit and regression suite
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
├── pom.xml                              # Build configuration (Java 21, Spring Boot 3.3.4)
└── README.md
```

---

## Build & Run

**Prerequisites:** JDK 21+, Apache Maven, and Ollama running locally (`ollama pull qwen2.5-coder:1.5b`).

**1. Configure properties**

```bash
export GITHUB_WEBHOOK_SECRET="your_webhook_secret"
export GITHUB_TOKEN="ghp_your_github_personal_access_token"
```

> If `github.webhook.secret` is blank, `HmacVerifier` runs in development bypass mode and skips signature checks. Never leave it blank in production.

**2. Build and run**

```bash
mvn clean package
mvn spring-boot:run   # serves on port 8080
```

**3. Or run with Docker**

```bash
docker compose up --build
```

Point your repository's webhook at `POST /api/webhook/github` with content type `application/json` and the same secret.

---

## Use Claude Instead of a Local Model

The fix step can call Claude through the Anthropic Messages API instead of Ollama. Detection does not change. Ollama stays the default.

```bash
export LLM_PROVIDER=anthropic
export ANTHROPIC_API_KEY="your_key"
export ANTHROPIC_MODEL="claude-sonnet-5-5"   # optional, this is the default
mvn spring-boot:run
```

| Variable | Default | Meaning |
| :--- | :--- | :--- |
| `LLM_PROVIDER` | `ollama` | `ollama` or `anthropic` |
| `ANTHROPIC_API_KEY` | | Required for `anthropic`. Read from the environment only, never logged or written anywhere |
| `ANTHROPIC_MODEL` | `claude-sonnet-5-5` | Any Claude model ID, for example `claude-haiku-5-5` or `claude-opus-5-5` |
| `OLLAMA_MODEL` | `qwen2.5-coder:1.5b` | Local model name |

With `anthropic`, each flagged snippet is sent to Anthropic's API, so the "nothing leaves your machine" property no longer holds, and each request costs money. Prices at the time of writing (December 2026, [pricing page](https://platform.claude.com/docs/en/about-claude/pricing)): Sonnet 5.5 is $2 per million input tokens and $10 per million output tokens, Haiku 5.5 is $0.10 and $0.50, Opus 5.5 is $4 and $20.

---

## Testing

```bash
mvn test
```

```text
Tests run: 106, Failures: 0, Errors: 0, Skipped: 0
BUILD SUCCESS
```

The 106 tests cover:

- Folder scanning: finding both rules, skipping test folders, skipping files that are not valid Java
- Dynamic SQL string concatenation detection and false-positive filtering
- Literal credential assignments against variable-name sets
- Secret false alarms from the survey (config keys, headers, messages, paths, regexes) and real secrets that must still be flagged
- Code-block isolation and AST parse validation in `FixValidator`
- Valid, invalid, malformed and bypassed HMAC-SHA256 signatures
- The Claude and Ollama clients against a local mock HTTP server (headers, request body, token usage, errors, retry)
- Fix scoring: good fixes, unchanged or broken answers, new findings, changed method signatures, and fixes that only dodge the scanner
- The evaluation runner: detection counts, cost from token usage, the spend and request caps, and the corpus labels

---

## Current Scope & Limitations

- **Syntax validation only:** `FixValidator` checks syntax with `StaticJavaParser.parseCompilationUnit()`. It does not do symbol resolution, type resolution or classpath compilation.
- **Two rules so far:** dynamic SQL concatenation and hardcoded string secrets. There is no data-flow or cross-file taint tracking, which is why the SQL rule scores low on the OWASP Benchmark (see above). Broader CWE coverage is not implemented.
- **Model size:** defaults to `qwen2.5-coder:1.5b` for fast local inference. Complex refactors may need a larger model, and suggestions should be reviewed by a person.

---

## Tech Stack

- **Language & framework:** Java 21, Spring Boot 3.3.4
- **AST parsing:** JavaParser
- **Local AI:** Ollama (qwen2.5-coder:1.5b)
- **Optional hosted AI:** Claude via the Anthropic Messages API (`java.net.http`, no SDK)
- **Security:** HMAC-SHA256 (`javax.crypto.Mac`, constant-time `MessageDigest.isEqual`)
- **Deployment & testing:** Docker, Docker Compose, Maven, JUnit
