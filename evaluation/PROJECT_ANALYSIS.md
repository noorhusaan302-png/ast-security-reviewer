# Project-wide analysis: stage results

The bounded project index was profiled on 20 pinned repositories with two concurrent workers, a 1,536 MiB Java heap per worker, 10,000 source files and 64 MiB total source bytes. Time includes checkout and is not pure scan time. Peak RSS is measured per Java process by macOS `/usr/bin/time -l`. An error is not a completed scan. The separate partial call graph was not included in these profile runs.

| Repository | Result | Seconds including checkout | Peak RSS MiB |
| --- | --- | ---: | ---: |
| MisterBooo/LeetCodeAnimation | completed | 22.07 | 87.0 |
| NationalSecurityAgency/ghidra | file limit | 12.6 | 72.2 |
| ReactiveX/RxJava | completed | 9.28 | 1724.0 |
| TeamNewPipe/NewPipe | completed | 4.33 | 547.0 |
| TheAlgorithms/Java | completed | 3.59 | 764.1 |
| apache/dubbo | heap exhausted | 17.94 | 1728.5 |
| ashishps1/awesome-system-design-resources | completed | 0.55 | 94.5 |
| dbeaver/dbeaver | heap exhausted | 22.55 | 1738.9 |
| doocs/advanced-java | completed | 1.2 | 82.6 |
| elastic/elasticsearch | file limit | 37.54 | 72.7 |
| google/guava | heap exhausted | 14.46 | 1771.9 |
| iluwatar/java-design-patterns | completed | 3.76 | 486.9 |
| jeecgboot/JeecgBoot | completed | 5.62 | 762.3 |
| kdn251/interviews | completed | 4.05 | 226.2 |
| lysine-dev/retrofit | completed | 2.27 | 305.8 |
| macrozheng/mall | completed | 2.76 | 532.0 |
| skylot/jadx | completed | 5.06 | 830.6 |
| spring-projects/spring-boot | heap exhausted | 30.04 | 1773.3 |
| spring-projects/spring-framework | heap exhausted | 32.4 | 1714.0 |
| termux/termux-app | completed | 2.53 | 413.8 |

OWASP SQL results: baseline TP 166, FP 142, FN 106, TN 90 (precision 53.9%, recall 61.0%, F1 57.2%). Project-indexed stage TP 230, FP 196, FN 42, TN 36 (precision 54.0%, recall 84.6%, F1 65.9%). This reports file-level leads, not validated vulnerabilities. Cross-file receiver resolution increased both true and false positives.

The index resolves explicitly declared top-level project types, static fields, simple static return expressions, and direct interface implementations. It does not implement Java-complete symbol resolution, a complete call graph, a flow-sensitive interprocedural taint solver, object/field propagation, or validated sanitizers. The separate graph is partial and is not used by the SQL visitor. Recursion in the simple return summary is guarded, not analyzed to a fixed point. Exceeding file/input/call limits fails; the input byte limit does not guarantee the JVM stays below its heap cap, as the failed profiles demonstrate.

Five independently selected mixed NIST SARD cases were run via `evaluation/juliet_independent_project.py`; file-level lead counts cannot establish precision or recall. See `evaluation/juliet_independent_project_final.json`. Profile commands and raw per-repository results are in `evaluation/project_corpus.py` and `evaluation/project_profiles/`. Hosted or production results are not claimed.

The 20-repository profile was captured before the subsequent class-name-shadowing fix and before the partial call-graph API was added; the memory numbers are not final call-graph measurements. Individual files under `project_profiles` retain peak RSS, checkout-inclusive time, and scan-only time where it could be recovered from the captured output. Two large projects reached the configured file limit and five exhausted the capped heap. No completed project-wide analysis is claimed for those seven.

After the shadowing fix, OWASP remained at TP 230, FP 196, FN 42 and TN 36 (`owasp_sql_project_shadow_final.json`). The project index and simple static-return summary do not implement whole-program soundness. In particular, interface implementation candidates in `ProjectCallGraph` are direct-only, calls through most expressions and inherited implementations remain unresolved, and the graph is not used by taint analysis. Safe handling of unresolved dependencies is not a proof that no vulnerability exists.

Reproduction after `mvn -q verify dependency:build-classpath -Dmdep.outputFile=/tmp/ast-project-cp`:

```sh
mkdir -p /tmp/ast-project-adapter
javac -cp "target/classes:$(cat /tmp/ast-project-cp)" -d /tmp/ast-project-adapter evaluation/ProjectBatchScan.java
CP="$PWD/target/classes:/tmp/ast-project-adapter:$(cat /tmp/ast-project-cp)"
python3 evaluation/owasp_project.py /tmp/benchmark-java "$CP"
python3 evaluation/juliet_independent_project.py "$CP"
python3 evaluation/project_corpus.py "$CP"
```

The repository profile downloads public pinned source revisions, runs two workers, sets a 1,536 MiB Java heap per worker and may take substantial time and memory. It does not run the optional partial call graph.
