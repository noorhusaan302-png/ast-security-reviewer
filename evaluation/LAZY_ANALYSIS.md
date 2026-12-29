# Lazy project analysis evaluation

The project index retains paths plus at most eight recently used syntax trees. JavaParser token storage remains enabled to preserve finding line numbers. The project test adapter allowed 100,000 files and 512 MiB of aggregate source input, with a 1,536 MiB Java heap per worker. Two workers ran concurrently. The CLI defaults remain lower and can be configured. Profile results are from the final scanner implementation; the later CLI-only configuration change does not affect the adapter.

| Repository | Result | Scan seconds | Peak RSS MiB | File/resolution errors | Ambiguous declarations |
| --- | --- | ---: | ---: | ---: | ---: |
| MisterBooo/LeetCodeAnimation | completed | 0.28 | 91.1 | 3 | 4 |
| NationalSecurityAgency/ghidra | completed | 50.73 | 524.4 | 0 | 1 |
| ReactiveX/RxJava | completed | 17.29 | 379.7 | 7 | 0 |
| TeamNewPipe/NewPipe | completed | 2.2 | 304.2 | 0 | 0 |
| TheAlgorithms/Java | completed | 4.19 | 306.8 | 0 | 0 |
| apache/dubbo | completed | 10.42 | 353.6 | 0 | 84 |
| ashishps1/awesome-system-design-resources | completed | 0.27 | 104.3 | 0 | 0 |
| dbeaver/dbeaver | completed | 18.96 | 429.3 | 2 | 3 |
| doocs/advanced-java | completed | 0.16 | 83.0 | 0 | 0 |
| elastic/elasticsearch | completed | 153.55 | 768.7 | 5 | 39 |
| google/guava | completed | 11.45 | 365.4 | 0 | 1497 |
| iluwatar/java-design-patterns | completed | 2.07 | 258.7 | 0 | 8 |
| jeecgboot/JeecgBoot | completed | 3.49 | 293.7 | 0 | 4 |
| kdn251/interviews | completed | 0.91 | 216.9 | 5 | 269 |
| lysine-dev/retrofit | completed | 1.18 | 269.5 | 0 | 2 |
| macrozheng/mall | completed | 1.81 | 292.9 | 0 | 0 |
| skylot/jadx | completed | 4.38 | 328.8 | 0 | 0 |
| spring-projects/spring-boot | completed | 11.89 | 355.3 | 0 | 142 |
| spring-projects/spring-framework | completed | 19.43 | 353.8 | 0 | 9 |
| termux/termux-app | completed | 1.86 | 311.4 | 0 | 0 |

All 20 processes exited successfully. The run reported 22 file/resolution errors and 2,062 duplicate declaration diagnostics; successful exit does not mean all files parsed or all symbols resolved. Peak process RSS across the 20 was 768.7 MiB; sum of per-process scan times was 316.52 seconds, not wall-clock time. The preceding retained-tree profile had five heap failures and two file-limit failures with the same 1,536 MiB heap cap. Raw per-repository results are in `project_profiles_lines_final/`.

The OWASP project run found 230 TP, 196 FP, 42 FN and 36 TN (precision 53.99%, recall 84.56%, F1 65.90%), unchanged from the pre-lazy project baseline. On this workload peak RSS fell from 1,304,821,760 bytes with retained trees to 364,773,376 bytes with the lazy index and source locations retained. This is a local comparison, not a production guarantee.

All 196 false-positive files had a single medium-severity SQL lead; all 230 true-positive files also had medium-severity leads, so excluding that category would discard true positives. Sink-site syntax for the false-positive files: 74 prepared/call construction sites, 76 JDBC execute sites and 46 Spring JDBC query sites. These counts classify syntax, not verified root causes. Representative cases require tracking safe constants or transformations through helper/interface calls, collections and branches; unresolved values are conservatively reported. A full root-cause classification has not been manually validated.

The SQL visitor now uses the call-graph target resolver for bounded direct-interface return summaries (at most 256 indexed types and 32 targets); a possible tainted return can raise a lead, while incomplete dispatch cannot prove a safe return. This is not a general interprocedural flow-sensitive solver. Object-field taint and validated SQL sanitizers remain unimplemented. A method named sanitize is not assumed safe. The held-out NIST cases are mixed safe/vulnerable files and do not support a defensible precision/recall estimate.

Reproduce with `mvn -q verify`, compile `evaluation/ProjectBatchScan.java` against the runtime classpath, then use `evaluation/owasp_project.py` and `evaluation/project_corpus.py`; see `PROJECT_ANALYSIS.md` for complete setup. The profile checks out 20 public pinned revisions, uses two workers and takes substantial network, CPU and disk resources.

## Follow-up: exact instances and changed source files

A directly constructed, unreassigned local instance can use an unambiguous simple return summary; assignment and reassignment invalidate its exact type. OWASP on the final code (`owasp_sql_stamp_final.json`) reports 230 TP, 194 FP, 42 FN and 38 TN: precision 54.25%, recall 84.56%, F1 66.09%. This reduces two false positives relative to 230/196/42/36; it does not reach the accuracy targets. Independent mixed NIST case results (`juliet_stamp_final.json`) do not support a precision or recall estimate.

The lazy index records file size, modification time and file key and fails a resolution or scan if these change. It checks again after loading a file, including before reusing a cached tree. This catches ordinary edits and replacements; metadata can be preserved or forged, so use an immutable checkout for trustworthy results. Maven verify passed 61 tests. The earlier 20-repository profile predates this exact-instance and file-metadata change; it remains a scalability baseline, not a final-code rerun.

The local `noor-ast-stamp-final:local` image built and its fresh Docker Scout scan returned zero matches. Local container checks passed health, invalid signature rejection, duplicate rejection before and after restart, non-root UID 10001, read-only root, and configured resource limits. These checks do not establish production readiness or eliminate future dependency advisories.
