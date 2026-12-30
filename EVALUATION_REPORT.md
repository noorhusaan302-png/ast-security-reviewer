# Evaluation report

## Two-hour memory test (2026-12-29)

Run on the code of commit e1777c0 (version 1.0.0; the run log shows its hash
from before the history was rewritten, ac52bcf), arm64 container, 2 CPUs, 768 MiB, six
concurrent senders, no restart. Command: `python3 evaluation/soak.py IMAGE 120
DIR`. Raw measurements are in `evaluation/soak-2h/`.

| Measure | Result |
| --- | --- |
| Requests | 80,976 (11.25 per second), 0 unexpected responses |
| 503 (all review permits busy) | 1,199 (1.5%) |
| Latency p50 / p95 / p99 | 36 / 47 / 53 ms |
| Process RSS | 188 MiB at start, 200 MiB at end; growth between 2nd and 4th quarter 0.1 MiB |
| Heap after forced full collection | 14 to 26 MiB; median growth 0.5 MiB |
| JVM native memory | about 164 MiB, flat from minute 15 |
| CPU (median) | 18% |

The pass rule, fixed before the run, was met: the Java process is stable. Total
container memory (which also counts kernel and file cache) still rose steadily,
from about 236 to 257 MiB, and was not flat when the run ended. Its cause has
not been measured. The 503 rate is above the 1% alert level in DEPLOYMENT.md
under this load.

## Merged code (2026-12-29)

After merging with the v1.1.0 code line there are two SQL analyzers. Current
numbers for both are in the README and in `evaluation/integrated_*.json`. The
sections below this one describe the cross-file analyzer or earlier work.

| Parser and resource check (scanner rules, `--include-tests`) | Files parsed | Not parsed | Time | Peak RSS | Methods skipped |
| --- | ---: | ---: | ---: | ---: | ---: |
| 20 pinned public repositories | 95,937 | 20 | 168 s | 1.1 GB | 16 |
| JDK sources | 14,669 | 2 | 38 s | 0.57 GB | 0 |

Neither run crashed. Unsupported patterns are listed under "Current Scope &
Limitations" in the README. Warnings on these corpora are unlabelled, so no
precision is claimed for them.

## Flow-sensitive analyzer (2026-12-28)

The latest repository scan and soak are in [final verification](evaluation/FINAL_VERIFICATION.md);
its figures replace the repository rows in the scale table below.

This section supersedes the SQL accuracy figures further down, which describe
the earlier lexical rule.

### Protocol, fixed before the analyzer was written

- OWASP BenchmarkJava (revision `86d670ff`): even-numbered SQL cases for
  development, odd-numbered held out and their errors never listed.
- NIST Juliet Java 1.3 CWE-89 (archive SHA-256 `d985f417…7e60`): sources not
  read, scored once after the analyzer was frozen
  (`evaluation/analyzer_freeze.sha256`).
- Primary measure: all leads. Secondary: `HIGH` confidence only.
- No benchmark names, paths or identifiers appear in the analyzer.

Disclosures: the author knew the general structure of both suites; earlier work
on this project had inspected OWASP failures (including cases now in the
held-out half) and had probed 15 Juliet SARD cases; helper classes of the
benchmark were read during development. "Held out" therefore means held out
from this rewrite, not never seen.

### Results

| Data | TP | FP | FN | TN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Previous rule, OWASP all (504 files) | 230 | 194 | 42 | 38 | 54.25% | 84.56% | 66.09% |
| Previous rule, Juliet (8340 flows) | 1716 | 2232 | 504 | 3888 | 43.47% | 77.30% | 55.64% |
| New, OWASP development (254) | 138 | 17 | 0 | 99 | 89.03% | 100% | 94.20% |
| **New, OWASP held out (250)** | 134 | 18 | 0 | 98 | **88.16%** | **100%** | **93.71%** |
| **New, Juliet independent first run** | 2050 | 840 | 170 | 5280 | **70.93%** | **92.34%** | **80.23%** |
| New, Juliet after two fixes (development) | 2160 | 780 | 60 | 5340 | 73.47% | 97.30% | 83.72% |

`HIGH` only: OWASP held out 19/0/115/116 (100% precision, 14.2% recall);
Juliet first run 500/0/1720/6120 (100% precision, 22.5% recall).

**The 85% precision target is met on OWASP and missed on Juliet.** The last row
is not independent: after the first Juliet run its errors were inspected and two
general defects fixed (`Properties.load`/bulk map writes returning proven-clean
values, and state flowing past endless loops). Later probing found a wider
class of the same defect: builders, lists, arrays and objects written by
unmodelled code stayed proven clean. That is fixed and covered by tests; the
scores did not change.

### Remaining errors

- Juliet false positives (780): 13 cross-file flow variants, one cause. A
  public sink method concatenates its parameter, so it is reported although the
  only callers in the suite pass constants. Suppressing it needs a closed-world
  assumption that would hide real flaws in library code.
- Juliet false negatives (60): variant 81. The lead is in an overriding method
  named `action`, which the scorer does not attribute to a flow. 120 leads fall
  outside scored methods. The scorer was left unchanged.
- OWASP false positives: the inspected development cases are dominated by
  values returned through an interface with unknown implementations, which is
  deliberately never proven safe.
- 14 Juliet files under `antbuild/` are build templates that do not parse.

### Scale and resources (one Apple silicon laptop, `-Xmx1536m`)

| Input | Files or types | Time | Peak RSS | Failures |
| --- | --- | ---: | ---: | --- |
| JDK 25 sources | 14,669 files | 501 s | 1,008 MiB | 2 parse errors (local `enum`), no crash |
| 18 public repositories | 63,197 types | 472 s total, 203 s max | 628 MiB max | 17 file or resolution errors, 4,046 duplicate names |
| Ghidra | 15,942 files | 266 s | 590 MiB | 0 errors |
| Elasticsearch | 35,631 files | 4,271 s (71 min) | 984 MiB | 5 errors, 41 duplicate names |

The 20 repositories are pinned revisions from the earlier sample. Ghidra and
Elasticsearch exceeded the harness's 240 s limit and were measured separately.
Repository timings predate the last analyzer fix (unmodelled writes into
arguments); accuracy figures and the JDK run include it. Scans ran alongside
other tests on one machine, so treat times as indicative. Elasticsearch is far
beyond the CLI's default limits (10,000 files, 64 MiB).

On the JDK run the analyzer reported 548 partial-analysis reasons (332
cross-file limit, 124 step or time budget, 92 dispatch fan-out). A partial file
may miss flaws.

Reproduce:

```sh
mvn -B verify
python3 evaluation/score.py owasp  BENCHMARK_DIR CLASSPATH
python3 evaluation/score.py juliet JULIET_DIR    CLASSPATH
```

Raw results: `evaluation/{owasp,juliet}_*.json`, `evaluation/project_profiles_flow/`.

---

# Earlier work: public Java repository evaluation

Status: 20 of 20 repository attempts finished. Scanner labels are not verified vulnerabilities.

Selection: first 20 GitHub search results for `language:Java stars:>1000`, sorted by stars, on 2026-12-27. Popular projects are not a representative sample. Revisions are recorded in the JSON files.

Commands (from the project root):

```sh
mvn test
mvn -q dependency:build-classpath -Dmdep.outputFile=/tmp/noor-ast-classpath
javac -cp "target/classes:$(cat /tmp/noor-ast-classpath)" -d /tmp evaluation/BatchScan.java
python3 evaluation/run.py
python3 evaluation/report.py
```

The runner shallow-clones each current default branch, records the commit, and scans every `.java` file it finds with the two existing visitors. Durations include cloning and scanning. Logs and full revision IDs are in `evaluation/results/`. Repeating later may select newer commits; use the recorded commit for an exact source reference. The scanner does not call Ollama. Errors include files that could not be parsed; empty Java repositories provide no coverage.

| Repository | Java files | Parsed | Errors | Findings by scanner severity | Seconds |
| --- | ---: | ---: | ---: | --- | ---: |
| apache/dubbo | 4346 | 4342 | 4 | {'CRITICAL': 15} | 59.29 |
| ashishps1/awesome-system-design-resources | 11 | 11 | 0 | {} | 1.01 |
| dbeaver/dbeaver | 7713 | 6417 | 1296 | {'CRITICAL': 82} | 90.83 |
| doocs/advanced-java | 1 | 1 | 0 | {} | 1.42 |
| elastic/elasticsearch | 35636 | 27312 | 8324 | {'CRITICAL': 411} | 537.71 |
| google/guava | 3198 | 3198 | 0 | {'CRITICAL': 20} | 82.77 |
| iluwatar/java-design-patterns | 2042 | 1971 | 71 | {'CRITICAL': 1} | 17.96 |
| jeecgboot/JeecgBoot | 995 | 992 | 3 | {'CRITICAL': 24} | 27.37 |
| kdn251/interviews | 515 | 510 | 5 | {} | 5.45 |
| lysine-dev/retrofit | 307 | 307 | 0 | {} | 6.68 |
| macrozheng/mall | 524 | 524 | 0 | {} | 6.66 |
| MisterBooo/LeetCodeAnimation | 11 | 11 | 0 | {} | 42.09 |
| NationalSecurityAgency/ghidra | 15942 | 14280 | 1662 | {'CRITICAL': 29} | 186.36 |
| ReactiveX/RxJava | 2463 | 1733 | 730 | {} | 46.65 |
| skylot/jadx | 2040 | 2040 | 0 | {'CRITICAL': 1} | 41.98 |
| spring-projects/spring-boot | 8742 | 8071 | 671 | {'CRITICAL': 25} | 60.62 |
| spring-projects/spring-framework | 9305 | 7879 | 1426 | {'CRITICAL': 16} | 101.08 |
| TeamNewPipe/NewPipe | 293 | 279 | 14 | {} | 10.44 |
| termux/termux-app | 202 | 201 | 1 | {'CRITICAL': 1} | 4.7 |
| TheAlgorithms/Java | 1671 | 1629 | 42 | {} | 17.23 |

## Manual inspection

Five findings were selected opportunistically, not as a statistically representative sample. At the recorded revisions:

- Spring Boot `Credential.java:28`: `<token>` is a documented placeholder username, not a secret. False positive.
- Spring Boot `RemoteDevToolsProperties.java:22`: HTTP header name, not a secret. False positive.
- Spring Boot `LiveReloadServerTests.java:162`: WebSocket URL construction, not an SQL query. False positive.
- Termux `TermuxPreferenceConstants.java:315`: preference key name, not a credential. False positive.
- Java Design Patterns `MongoDb.java:48`: hardcoded credential in an educational MongoDB example. The code is genuinely hardcoded; whether it is a vulnerability depends on deployment. No real exposure established.

This small, nonrandom sample cannot establish accuracy or a false-positive rate. Unchecked findings are leads only. No false-negative study was performed; successful parsing does not mean a file is free of vulnerabilities. Tests, examples, generated code and modern Java syntax can affect results. The scanner reports findings with its own severity labels; no independent severity assessment was made.

## Overall results

Across 20 attempts: 95957 Java files, 81708 parsed, 14249 file errors, and 625 unverified findings.
Error logs capture exception types rather than full parser diagnostics. Submodules are not initialized. The five manual checks are not a representative sample; a larger stratified review is needed.

## Follow-up investigation (2026-12-27)

All 14,249 original error records contain only `ParseProblemException`; the
original scan did not save diagnostic messages, so their individual root
causes cannot be counted retrospectively. The per-repository counts above are
complete exception counts, not root-cause counts.

To investigate, `python3 evaluation/sample.py` selected up to five evenly
spaced error paths per affected repository, using each recorded revision. All
58 selected files from 13 repositories downloaded successfully. The diagnostic
harness parsed them with JavaParser 3.26.3 using Java 11 and Java 21 settings;
results are in `evaluation/diagnostics.tsv`. The original parser default was
independently checked as `JAVA_11`. These are stratified convenience samples,
not population estimates.

| First Java 11 diagnostic | Sample files | Follow-up |
| --- | ---: | --- |
| `instanceof` patterns | 22 | All parse at Java 21 |
| Records | 16 | All parse at Java 21 |
| Switch expressions | 5 | All parse at Java 21 |
| Text blocks | 3 | All parse at Java 21 |
| Multiple switch labels | 2 | All parse at Java 21 |
| `_` reserved keyword | 4 | Still rejected at Java 21; examples use unnamed lambda parameters. Their project language level must be checked before classifying validity. |
| Parse error | 5 | Still rejected at Java 21; sampled interview examples declare class names beginning with digits. |
| Unicode lexical error | 1 | Still rejected at Java 21. |

Thus 48 of 58 sampled failures disappear at Java 21; this establishes a
configuration-related cause for those files, not for all 14,249. For the
Unicode case, a standalone Java string containing a Unicode escape with two
`u` characters compiled with local `javac` 25.0.2 but was rejected by the
same JavaParser in both configurations. That is a reproducible parser or
configuration limitation; the full upstream file was not compiled. The five
interview examples look syntactically invalid, not necessarily implementation
bugs in the reviewer. Other failures remain unclassified.

Reproduce the sampled diagnostics after creating `/tmp/noor-ast-classpath`
as above:

```sh
javac -cp "$(cat /tmp/noor-ast-classpath)" -d /tmp evaluation/Diagnose.java
python3 evaluation/sample.py
python3 - <<'PY'
import json, pathlib, subprocess
r = pathlib.Path('evaluation')
m = json.loads((r / 'sample_manifest.json').read_text())
files = [str(r / x['local']) for x in m if x['kind'] == 'error' and 'local' in x]
cp = '/tmp:' + pathlib.Path('/tmp/noor-ast-classpath').read_text().strip()
subprocess.run(['java', '-cp', cp, 'Diagnose', *files], check=True)
PY
```

### Severity and manual review

The two visitor classes each construct findings with the literal `CRITICAL`;
there is no severity assessment. This directly explains all 625 labels.

A second, deterministic sample selected up to two evenly spaced findings per
repository and rule: 30 findings across 11 repositories. The full per-finding
review and revisions are in `evaluation/manual_review.csv`. Manual inspection
classified 25 as false positives in their observed context (for example,
configuration keys, test fixtures, non-SQL `execute` calls, and constant
SQL concatenation), and five as needing more context, including quoted SQL
identifiers and an educational credential. None of those five is established
as an exploitable vulnerability. This is not a random or representative sample,
and neither these counts nor the earlier five checks establish precision,
recall, or a general false-positive rate.

### Proposed changes for review — not implemented

1. Configure the parser using the target project's Java language level, allow
   explicit override, and record full parse diagnostics, parser version, and
   scan coverage; investigate Unicode preprocessing and newer-language support.
2. For SQL findings, resolve the receiver type and sink, distinguish constant
   expressions, and trace untrusted input through identifier quoting or
   parameterization. Preserve uncertain cases as review leads.
3. For credentials, distinguish secret values from key names, placeholders,
   test fixtures and examples, and assess whether a value can reach a real
   authentication boundary. Avoid printing sensitive values in reports.
4. Replace fixed severity with documented, contextual rules and an explicit
   unknown/unverified state. Validate on a labelled, stratified dataset with
   both positive and negative examples before reporting accuracy.

## Implementation rescan (2026-12-27)

All 20 repositories used their original recorded revisions; no revisions differed. The same 95,957 Java files were enumerated. Original parse success was 81,708 (85.15%); after changes it was 95,184 (99.19%). Errors fell from 14,249 to 773. Finding count increased from 625 to 974 as more files were parsed; this is not evidence of higher detection accuracy. Severity labels changed from 625 CRITICAL to 818 MEDIUM, 82 INFO and 74 LOW. The sum of per-repository elapsed times was 1,348.30 seconds before and 949.22 seconds after; scans were concurrent and these are not wall times or controlled performance benchmarks. Two affected repositories were rerun after an overlapping Maven build caused transient class-loading errors; only retry results are included.

| Repository | Files | Parsed before / after | Errors before / after | Findings before / after | After severity | After elapsed seconds |
| --- | ---: | ---: | ---: | ---: | --- | ---: |
| MisterBooo/LeetCodeAnimation | 11 | 11 / 11 | 0 / 0 | 0 / 0 | {} | 33.96 |
| NationalSecurityAgency/ghidra | 15942 | 14280 / 15765 | 1662 / 177 | 29 / 59 | {'MEDIUM': 27, 'INFO': 3, 'LOW': 29} | 124.94 |
| ReactiveX/RxJava | 2463 | 1733 / 1886 | 730 / 577 | 0 / 0 | {} | 26.28 |
| TeamNewPipe/NewPipe | 293 | 279 / 293 | 14 / 0 | 0 / 0 | {} | 6.56 |
| TheAlgorithms/Java | 1671 | 1629 / 1671 | 42 / 0 | 0 / 0 | {} | 13.86 |
| apache/dubbo | 4346 | 4342 / 4346 | 4 / 0 | 15 / 15 | {'INFO': 6, 'MEDIUM': 8, 'LOW': 1} | 31.42 |
| ashishps1/awesome-system-design-resources | 11 | 11 / 11 | 0 / 0 | 0 / 0 | {} | 0.88 |
| dbeaver/dbeaver | 7713 | 6417 / 7710 | 1296 / 3 | 82 / 121 | {'LOW': 14, 'MEDIUM': 103, 'INFO': 4} | 86.2 |
| doocs/advanced-java | 1 | 1 / 1 | 0 / 0 | 0 / 0 | {} | 1.54 |
| elastic/elasticsearch | 35636 | 27312 / 35626 | 8324 / 10 | 411 / 691 | {'MEDIUM': 602, 'INFO': 67, 'LOW': 22} | 380.83 |
| google/guava | 3198 | 3198 / 3198 | 0 / 0 | 20 / 20 | {'MEDIUM': 20} | 37.57 |
| iluwatar/java-design-patterns | 2042 | 1971 / 2042 | 71 / 0 | 1 / 2 | {'MEDIUM': 2} | 12.46 |
| jeecgboot/JeecgBoot | 995 | 992 / 995 | 3 / 0 | 24 / 24 | {'MEDIUM': 23, 'INFO': 1} | 12.23 |
| kdn251/interviews | 515 | 510 / 510 | 5 / 5 | 0 / 0 | {} | 5.76 |
| lysine-dev/retrofit | 307 | 307 / 307 | 0 / 0 | 0 / 0 | {} | 3.75 |
| macrozheng/mall | 524 | 524 / 524 | 0 / 0 | 0 / 0 | {} | 4.37 |
| skylot/jadx | 2040 | 2040 / 2040 | 0 / 0 | 1 / 1 | {'LOW': 1} | 16.97 |
| spring-projects/spring-boot | 8742 | 8071 / 8742 | 671 / 0 | 25 / 24 | {'MEDIUM': 22, 'INFO': 1, 'LOW': 1} | 52.23 |
| spring-projects/spring-framework | 9305 | 7879 / 9304 | 1426 / 1 | 16 / 16 | {'MEDIUM': 10, 'LOW': 6} | 92.48 |
| termux/termux-app | 202 | 201 / 202 | 1 / 0 | 1 / 1 | {'MEDIUM': 1} | 4.93 |

Detailed failure diagnostics and per-repository findings are in `evaluation/results_after/`; these logs may include source-derived parser diagnostics. To reproduce: run `mvn test`, compile `evaluation/BatchScan.java` as above, then `python3 evaluation/run_after.py` and `python3 evaluation/comparison.py`. The runner shallow-clones and fetches original commits where required. Do not run Maven builds while it is scanning.

A deterministic follow-up sample selected up to four evenly spaced findings per repository and rule: 54 findings from the new scan. Local contextual review classified 44 as false positives, 10 as uncertain, and none as confirmed. Reasons and exact locations are in `evaluation/manual_review_after.csv`; several uncertain SQL cases require data-flow review. This is not a random or representative sample and cannot support an accuracy, false-positive-rate, or false-negative-rate claim. The earlier sample overlaps and must not be treated as independent.

## Portfolio rescan

All 20 repositories were scanned at their original commits and enumerated
95,957 Java files. Parsing improved from 81,708 in the original evaluation
and 95,184 in the previous iteration to 95,911 (99.95%). File errors fell
from 14,249 originally and 773 previously to 46. The 773 previous diagnostic
rows contained 732 reserved-underscore messages, 40 other parse errors
and one other diagnostic. The remaining 46 consist of 27 unsupported
flexible constructor bodies in Ghidra, 13 grammar errors across four
repositories, and six RxJava record accessor validation diagnostics.
Each category describes the parser's output, not a compiler verdict.

The previous iteration emitted 974 leads (818 medium, 82 informational,
74 low). This run emitted 866 (421 medium, 437 informational, eight low).
Summed per-repository durations were 949.22 and 1,012.43 seconds respectively,
including checkout. These were concurrent runs under different machine load.
The timing difference does not isolate analyzer runtime.

Of 44 previously reviewed false positives, 16 were absent by repository,
path, line and rule, while 28 remained. Of 10 unresolved leads, eight
remained and two were absent. Absence can reflect parser or rule changes
and does not establish that the two uncertain cases were benign. None of
the earlier 54 cases was confirmed as a vulnerability. Labs and regression
fixtures exercise known positive and negative behavior, but a larger
independently labelled corpus and recall study remain open.

| Repository | Parsed before / after | Errors before / after | Leads before / after | Current seconds |
| --- | ---: | ---: | ---: | ---: |
| MisterBooo/LeetCodeAnimation | 11 / 11 | 0 / 0 | 0 / 0 | 39.70 |
| NationalSecurityAgency/ghidra | 15765 / 15915 | 177 / 27 | 59 / 29 | 169.19 |
| ReactiveX/RxJava | 1886 / 2456 | 577 / 7 | 0 / 0 | 30.35 |
| TeamNewPipe/NewPipe | 293 / 293 | 0 / 0 | 0 / 0 | 7.15 |
| TheAlgorithms/Java | 1671 / 1671 | 0 / 0 | 0 / 0 | 16.96 |
| apache/dubbo | 4346 / 4346 | 0 / 0 | 15 / 10 | 32.22 |
| ashishps1/awesome-system-design-resources | 11 / 11 | 0 / 0 | 0 / 0 | 0.74 |
| dbeaver/dbeaver | 7710 / 7711 | 3 / 2 | 121 / 105 | 91.39 |
| doocs/advanced-java | 1 / 1 | 0 / 0 | 0 / 0 | 1.05 |
| elastic/elasticsearch | 35626 / 35631 | 10 / 5 | 691 / 645 | 378.61 |
| google/guava | 3198 / 3198 | 0 / 0 | 20 / 20 | 36.32 |
| iluwatar/java-design-patterns | 2042 / 2042 | 0 / 0 | 2 / 2 | 14.99 |
| jeecgboot/JeecgBoot | 995 / 995 | 0 / 0 | 24 / 23 | 12.45 |
| kdn251/interviews | 510 / 510 | 5 / 5 | 0 / 0 | 6.44 |
| lysine-dev/retrofit | 307 / 307 | 0 / 0 | 0 / 0 | 3.67 |
| macrozheng/mall | 524 / 524 | 0 / 0 | 0 / 0 | 3.82 |
| skylot/jadx | 2040 / 2040 | 0 / 0 | 1 / 0 | 16.36 |
| spring-projects/spring-boot | 8742 / 8742 | 0 / 0 | 24 / 22 | 49.58 |
| spring-projects/spring-framework | 9304 / 9305 | 1 / 0 | 16 / 10 | 97.98 |
| termux/termux-app | 202 / 202 | 0 / 0 | 1 / 0 | 3.46 |

Reproduce from the project root using the previous commit manifests in
`evaluation/results/`. Inspect JSON rows in `evaluation/results_v3/` for
commits, durations and severity counts. Detailed diagnostic paths stay local.

```sh
mvn test
mvn -q dependency:build-classpath -Dmdep.outputFile=/tmp/noor-ast-v3-cp
mkdir -p /tmp/noor-ast-v3
cp -R target/classes/com /tmp/noor-ast-v3/
javac -cp "/tmp/noor-ast-v3:$(cat /tmp/noor-ast-v3-cp)" -d /tmp/noor-ast-v3 evaluation/BatchScan.java
REVIEW_OUTPUT=results_v3 REVIEW_CLASSPATH="/tmp/noor-ast-v3:$(cat /tmp/noor-ast-v3-cp)" python3 evaluation/run_after.py
```

## Scoped data-flow and parser verification

All 20 repository revisions matched the portfolio rescan. The same 95,957
files produced 95,935 successful parses (99.98%) and 22 errors, versus
95,911 successful parses and 46 errors previously. Ghidra's 27 flexible
constructor-body failures resolved under the Java 25 retry. Three
LeetCodeAnimation files now fail UTF-8 decoding explicitly. Remaining
diagnostics include six RxJava record accessor checks and 13 other grammar
diagnostics. The scanner does not replace malformed bytes or retry arbitrary
syntax with disabled validators.

| Measurement | Prior | Current |
| --- | ---: | ---: |
| Lead count | 866 | 875 |
| Informational | 437 | 437 |
| Low | 8 | 29 |
| Medium | 421 | 409 |
| High | 0 | 0 |
| Sum of repository elapsed seconds | 1,012.43 | 1,142.10 |

No repository lead was verified as an exploitable vulnerability in this
iteration. Counts can change with parsing coverage and control flow.
Per-repository outcomes are in `evaluation/results_prod/*.json`. The local
macOS `/usr/bin/time -l` run measured 420.60 s wall time, 1,862.86 s user CPU,
136.19 s system CPU and 632,029,184 bytes maximum resident set size as
reported by the command for the runner with children. That is not an
aggregate simultaneous peak. Repository checkout and shared machine load
affect these timings. Hardware was Apple M4 with 16 GiB RAM.

### OWASP Benchmark for Java, SQL-injection labels only

Static scan of revision `86d670ff5ef683a73ba81926c7ba69412e77d364`, using
expectedresults-1.2.csv. None of the target application code was executed.
A case is positive if at least one SQL rule lead appears in that case's file.
All 504 cases parsed in both runs. The regression tests are authored controls
and excluded from this evaluation. Two example cases were inspected for
input format before scoring, so this was not a fully blinded study.

| Measurement | Prior binary | Current binary |
| --- | ---: | ---: |
| True positive | 0 | 166 |
| False positive | 0 | 142 |
| False negative | 272 | 106 |
| True negative | 232 | 90 |
| Precision | Undefined, zero positive predictions | 53.90% |
| Recall | 0.00% | 61.03% |
| F1 | 0.00% | 57.24% |
| Scanner elapsed seconds | 2.37 | 2.43 |

This dataset tests SQL leads only. Syntactic features and generated examples
limit transfer to other datasets. High false-positive counts and 106 missed
positives rule out efficacy claims. See the source labels in the
[OWASP Benchmark Java repository](https://github.com/OWASP-Benchmark/BenchmarkJava/tree/86d670ff5ef683a73ba81926c7ba69412e77d364).

Reproduce with the pinned corpus. The output files are
`evaluation/owasp_sql_before.json` and `evaluation/owasp_sql_prod.json`.
Use an isolated checkout directory and a newly compiled class snapshot.

```sh
git clone https://github.com/OWASP-Benchmark/BenchmarkJava.git /tmp/benchmark-java
git -C /tmp/benchmark-java checkout --detach 86d670ff5ef683a73ba81926c7ba69412e77d364
mvn -B test dependency:build-classpath -Dmdep.outputFile=/tmp/reviewer-cp
mkdir -p /tmp/reviewer-scan
cp -R target/classes/com /tmp/reviewer-scan/
CP="/tmp/reviewer-scan:$(cat /tmp/reviewer-cp)"
javac -cp "$CP" -d /tmp/reviewer-scan evaluation/BatchScan.java
python3 evaluation/owasp_sql.py /tmp/benchmark-java "$CP"
REVIEW_OUTPUT=results_prod REVIEW_CLASSPATH="$CP" python3 evaluation/run_after.py
```

## Docker release-gate follow-up

The reviewer now retains unknown values passed to a typed JDBC sink as
low-confidence leads rather than dropping them. The regression suite passed.
The OWASP SQL rerun remained 166 true positives, 142 false positives,
106 false negatives and 90 true negatives. This change does not establish
a score improvement. Results are in `evaluation/owasp_sql_docker_iteration.json`.

For an independent probe, `evaluation/juliet_heldout.py` selected five
fixed NIST SARD Juliet mixed CWE-89 case IDs spaced by 11. All eight Java
case files parsed and each case emitted SQL leads, 11 leads in total. Mixed
case archives include safe and unsafe paths. Case-level lead presence does
not establish whether any individual finding is a true positive, so no
precision, recall or F1 is reported for this small probe. Results and pinned
SARD version URLs are in `evaluation/juliet_heldout.json`. The independent
cases were fetched after the implementation change and were not used to tune
it.

A same-revision 20-repository rerun reached 17 successful scans. Three
repositories timed out on clone and again on retry, so a full comparable
total is unavailable. Previous evaluation counts remain the latest complete
20-repository comparison. Results are in
`evaluation/results_docker_iteration/`.

## SQL flow follow-up

On pinned OWASP BenchmarkJava revision `86d670ff5ef683a73ba81926c7ba69412e77d364`, the compound-assignment, cast and typed Spring JDBC changes produced 166 TP, 142 FP, 106 FN and 90 TN across 504 files: precision 53.9%, recall 61.0%, F1 57.2%, unchanged from the baseline. Forty-five Maven tests passed in an isolated copy of the current source.

Representative false negatives call Spring JDBC through a static field declared in a different file; the scanner parses each file independently and cannot resolve that field's type. The new Spring rule recognizes locally declared `JdbcTemplate`/`JdbcOperations` receivers but deliberately does not infer an arbitrary field's type from its name. Representative false positives involve unresolved helper or interface calls returning a value passed into SQL; without a project-level call graph or information about hidden state, assuming such calls are safe would suppress real risks. Control-flow joins, container contents, interprocedural side effects and safe SQL sanitizers are also not modeled. Achieving the requested accuracy requires a project-wide symbol model, call graph, flow-sensitive dataflow and independently validated source/sink/sanitizer models; the current lexical visitor cannot substantiate that target.

Five additional fixed NIST SARD cases (146292, 146303, 146314, 146325, 146336) were scanned separately from the earlier sample. The mixed cases contain both safe and vulnerable paths: file-level findings do not establish precision or recall. Inspecting the last manifest location showed that two were identifiable SQL sinks and both were flagged, while the other three locations were not sink lines, so no sink-level conclusion can be drawn for those three. Raw case-level output: `evaluation/juliet_independent.json`; location inspection: `evaluation/juliet_independent_locations.json`.

Reproduce the OWASP score after `mvn verify` and compiling `evaluation/BatchScan.java` with the project's dependency classpath, then run `python3 evaluation/owasp_sql.py /path/to/BenchmarkJava "$CLASSPATH"`. The previous 30 parsing errors were 13 syntax/parser failures, six JavaParser record-validation failures, three non-UTF-8 files and eight analyzer map-mutation errors (the latter fixed after that scan). These categories are from the previous scan and must not be presented as the final rescan results.

Exact local benchmark commands (with the pinned BenchmarkJava checkout already available):

```sh
mvn -q verify dependency:build-classpath -Dmdep.outputFile=/tmp/ast-eval-classpath
mkdir -p /tmp/ast-eval-batch
javac -cp "target/classes:$(cat /tmp/ast-eval-classpath)" -d /tmp/ast-eval-batch evaluation/BatchScan.java
CP="target/classes:/tmp/ast-eval-batch:$(cat /tmp/ast-eval-classpath)"
python3 evaluation/owasp_sql.py /tmp/benchmark-java "$CP"
python3 evaluation/juliet_independent.py "$CP"
```

The final pinned 20-repository scan (`evaluation/results_typed_jdbc`) completed without repository download failures: 95,957 Java files, 95,935 parsed, 22 file errors and 937 review leads (409 medium, 91 low, 437 informational). The sum of per-repository elapsed times was 1,390.28 seconds; repositories ran concurrently, so this is not wall-clock elapsed time. The 22 remaining errors comprise 13 parser/syntax failures, six record-validation failures and three invalid UTF-8 files. The eight map-mutation errors from the prior scan did not recur. This scan measures parser coverage and review leads, not vulnerability accuracy.
