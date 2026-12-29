# Java AST Security Reviewer

Finds likely SQL injection (CWE-89) and hardcoded credentials in Java source,
using JavaParser. Every finding is a lead for a person to confirm.

```mermaid
flowchart LR
    A[Java file or project] --> B[Parser and type index]
    B --> C[Flow-sensitive SQL analysis]
    B --> D[Credential name check]
    C --> E[Review leads with confidence]
    D --> E
    E --> F[CLI or signed webhook]
```

The SQL analysis follows values through branches, loops, switches, strings,
builders, arrays, collections, object fields and method calls, across files in
project mode. It never executes the code it reads.

## Accuracy

All leads, measured on labelled test suites (details and limits in the
[evaluation report](EVALUATION_REPORT.md)):

| Data | Precision | Recall | F1 |
| --- | ---: | ---: | ---: |
| OWASP Benchmark 1.2, held-out half (252 files) | 88.2% | 100% | 93.7% |
| NIST Juliet CWE-89, first run, independent (8340 flows) | 70.9% | 92.3% | 80.2% |

**Precision on independent data is below the 85% target.** Both suites are
synthetic; accuracy on real projects has not been measured. `HIGH` confidence
leads had no false positives on either suite but found only 14% and 23% of the
flaws, so do not filter to `HIGH` alone. The credential check is a simple name
match with no measured accuracy and known false positives.

## Use

Requires JDK 21 or newer and Maven.

```sh
mvn -B verify
mvn -q dependency:build-classpath -Dmdep.outputFile=target/classpath
java -cp "target/classes:$(cat target/classpath)" com.reviewer.engine.Main path/to/File.java
java -cp "target/classes:$(cat target/classpath)" com.reviewer.engine.Main path/to/project
```

Directory scans report files that could not be parsed and files that were only
partially analyzed. Neither may be read as clean.

The webhook service accepts a signed custom JSON payload containing
`source_code`. It does **not** fetch code from GitHub, so an ordinary GitHub
`pull_request` event yields no findings. See [deployment](DEPLOYMENT.md),
[incident response](INCIDENT_RESPONSE.md) and [security](SECURITY.md).

## Limitations

- A public method that builds SQL from a parameter is reported even if every
  caller in the project passes a constant. This causes all remaining Juliet
  false positives.
- A call through an interface or overridable method is never proven safe.
- Reflection, dependency injection, generated code, dependency jars and most
  framework behavior are not modelled. Custom sanitizers in unresolved code are
  not trusted.
- Sinks are limited to JDBC, Spring JDBC and JPA/Hibernate query methods.
- Very large or polymorphic code hits analysis budgets and is reported as partial.
- JavaParser 3.28 rejects local `enum` declarations.

[Release status](PRODUCTION_READINESS.md) · [developer guide](DEVELOPER_GUIDE.md)
