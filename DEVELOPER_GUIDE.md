# AST reviewer developer guide

**Current layout.** `visitors/Rules` (data-flow rules in `taint/`, plus the
secret rule) serves the command line scanner, action, webhook and evaluation.
`visitors/FlowSqlVisitor` (the `analysis/` package) serves the folder scan in
`engine/Main`. Models are called only when `LLM_PROVIDER` is set. Parts of the
text below describe the second path or earlier iterations; the README has the
current overview.

The project parses Java source and emits review leads for credential-like
literals and dynamic query construction. It is a useful study in what syntax
can establish and where type resolution and data flow become necessary.

```mermaid
flowchart LR
    A[Java source] --> P[Parser]
    P --> R[Rules: TaintAnalyzer and secret rule]
    R --> O[ScanCli, action, evaluation]
    R --> W[ReviewService and webhook]
    A --> I[ProjectIndex] --> F[FlowSqlVisitor and secret rule] --> M[Main folder scan]
```

## Recommended reading order

1. Read `engine/Main.java` and run it on a small Java file.
2. Read `SourceParser.java` and the parser tests in `RegressionTest.java`
   and `ContextRegressionTest.java`.
3. Read both visitors and the `Finding` record. Sketch the AST for a
   method call whose argument is a concatenation.
4. Read `ReviewService.java`, then `WebhookController.java`. Follow the
   source and evidence fields through each boundary.
5. Read `evaluation/BatchScan.java` and `evaluation/run_after.py` to see
   how local corpus results are collected without building target repositories.
6. Review the evaluation report and manual classifications before discussing
   detection quality in an interview.

## Parsing and analysis

A parser converts characters into an AST of declarations, expressions and
statements. `SourceParser` creates an isolated JavaParser per operation, sets
Java 21 and enables Java Unicode preprocessing. If the caller has not requested
a specific level and the diagnostic indicates a reserved underscore, it tries
Java 22. An explicit language level preserves the caller's compatibility
requirements. A failed parse remains a failure. The batch harness records the
diagnostic and moves to the next file. Detailed diagnostics can contain
source-derived text and should remain local until reviewed.

The SQL rule is the flow analysis described below. When a receiver's type is
unknown, only visibly assembled text passed to an execute-like method is
reported, at low confidence. The credential rule inspects
literal assignments to credential-like names, excludes specific metadata
values and placeholders, and lowers severity for fixtures and metadata-like
names. It never includes the literal in the finding. A test directory can
still contain a genuine secret, so fixture context lowers the label instead
of discarding the finding.

The review service produces deterministic, rule-specific manual guidance.
The experimental Ollama client and syntax validator are separate from that
flow. The optional client sends a fixed topic prompt without passing source text, and a loopback test checks its privacy and response handling. No generated patch is applied automatically. Syntax checks alone do
not verify compilation, semantic equivalence or security. The optional
webhook can post review comments when configured. Use the CLI and batch
runner for experiments that must stay local.

Earlier versions used the parser's Java 11 default, labelled every finding
critical and sent snippets to the model. Subsequent work added Java 21,
Unicode preprocessing, safer guidance and redacted evidence. This iteration
adds a scoped Java 22 retry and reduces several patterns found during manual
review. The reproducible evaluation pins revisions so the corpus is comparable.

## Reproduce and debug

```sh
mvn test
mvn -q dependency:build-classpath -Dmdep.outputFile=/tmp/noor-ast-classpath
java -cp "target/classes:$(cat /tmp/noor-ast-classpath)" com.reviewer.engine.Main path/to/File.java
```

Use `-Dreviewer.java.level=JAVA_21` before `-cp` to enforce Java 21. For
repository evaluation, follow the compile and runner commands in the
evaluation report. Use a stable class snapshot while running evaluations.
Check the sum of parsed files and errors against the enumerated file count,
and retain repository commit IDs. Summed per-repository durations include
checkout and parallel execution and should be interpreted accordingly.

## Interview questions

- **What can the AST establish about SQL injection?** It can show that an
  expression is concatenated before a call. Receiver identity, input origin
  and whether the value reaches a query require further analysis.
- **What is the difference between type resolution and taint tracking?**
  Resolution connects names to declarations and types. Taint tracking
  follows potentially untrusted data through assignments and call boundaries.
- **Why preserve parser failures?** Dropping them makes coverage look higher.
  Diagnostics separate unsupported input from successful analysis that found
  no leads.
- **What does lower severity mean here?** It reflects weaker contextual
  evidence from a heuristic. It is not a quantified probability or impact.
- **Can you infer recall from reviewing emitted findings?** No. You need
  independent ground truth, including vulnerabilities the scanner missed.
- **Why pin commits?** A repository changing between runs confounds a comparison
  of scanner versions. Matching commits hold the source tree constant.
- **Why avoid model-generated patches in this workflow?** A syntactically valid
  answer can change behavior or leave the issue intact. Privacy also requires
  controlling what source enters the prompt and where responses are sent.

## Exercises

1. Draw the AST for a record and a call with a binary expression. Change
   the configured Java level and compare diagnostics.
2. Write paired tests for dynamic JDBC values and bound parameters. Explain
   how each test can pass even if the tool cannot resolve types.
3. Add a small local type-resolution experiment for `Statement.execute`.
   Use an executor and a JDBC statement with the same method name to compare.
4. Inspect an uncertain lead from the manual review. Record the receiver,
   data origin and any validation before deciding whether to keep it.
5. Build a labelled set with safe and unsafe cases selected independently
   of tool output. Report coverage and confusion counts separately.

## Flow analysis and service boundaries

`analysis/SqlFlowAnalyzer` interprets each method with abstract values. `Value`
holds a taint level (`CLEAN < UNKNOWN < MAYBE < TAINTED`), a known constant and
a type. `State` holds variables and an abstract heap for lists, maps, arrays,
builders and objects. Constant conditions are pruned, branches are merged, and
calls are inlined to depth 5 across files through `engine/ProjectIndex`.
`JavaModels` lists the JDK, Servlet, JDBC and ORM methods it understands.

Two rules keep it honest: an unmodelled method never returns a proven-clean
value, and a call that could reach an unlisted subtype is never proven safe.
When a step, time or cross-file budget runs out, the analyzer keeps weak leads
for dynamic sink arguments and records the reason in `incomplete()`.

To change it, first add a safe case and an unsafe case to
`SqlFlowAnalyzerTest`, then run `mvn verify` and `evaluation/score.py`. Develop
against even-numbered OWASP cases only; see the evaluation report.

The webhook admits four reviews at once, reads at most one MiB and rejects
everything when no signing secret is configured.

**Interview question:** A query is safe on one branch and tainted on the other.
What should the merged value be, and what confidence should the lead have?

## Project index

`ProjectIndex` indexes every top-level and nested type in a bounded directory
and loads syntax trees on demand (8-unit cache; a file still in use is never
parsed twice). Duplicate type names resolve to the copy nearest the referring
file and stay unresolved when that is a tie. Sources must not change during a
scan. `Main` scans a directory, bounded by `reviewer.maxProjectFiles` (10,000)
and `reviewer.maxProjectBytes` (64 MiB). A byte bound is not a heap bound: set
`-Xmx` for large projects. `-Dreviewer.reportCallGraph=true` prints a partial
call graph that the analyzer itself does not use.

