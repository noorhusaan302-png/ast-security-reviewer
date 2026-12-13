# Evaluation results

Written by the evaluation runner (`eval/run.sh`). Do not edit by hand.

## Detection (AST rules only, no model)

Corpus: 504 files, 272 labelled vulnerabilities, 232 files with nothing to find. Run on 2026-12-12.

| Rule | Real vulnerabilities | Caught | Missed | False alarms | Precision | Recall |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| SQL_INJECTION_RISK | 272 | 94 | 178 | 76 | 94 of 170 (55.3%) | 94 of 272 (34.6%) |
| HARDCODED_SECRET | 0 | 0 | 0 | 0 | n/a | n/a |
| **Both rules** | 272 | 94 | 178 | 76 | 94 of 170 (55.3%) | 94 of 272 (34.6%) |

Files with nothing to find that were flagged anyway: 76 of 232.
The answer key is per file, so a finding counts as caught when the rule fires anywhere in a vulnerable file.

## Fix quality

|  | anthropic claude-haiku-5-5 | anthropic claude-opus-5-5 | anthropic claude-sonnet-5-5 |
| :--- | ---: | ---: | ---: |
| Runs | 3 | 1 | 1 |
| Findings fixed per run | 94 | 94 | 94 |
| Fixes passing, mean of runs (lowest to highest run) | 100.0% (100.0% to 100.0%) | 100.0% | 100.0% |
| 95% interval for the pass rate | 96.1% to 100.0% | 96.1% to 100.0% | 96.1% to 100.0% |
| Fixes passing, SQL_INJECTION_RISK, all runs | 282 of 282 (100.0%) | 94 of 94 (100.0%) | 94 of 94 (100.0%) |
| Fixes passing, HARDCODED_SECRET, all runs | n/a | n/a | n/a |
| Findings fixed in every run | 94 of 94 (100.0%) | 94 of 94 (100.0%) | 94 of 94 (100.0%) |
| Passing the stricter check, mean of runs (lowest to highest) | 100.0% (100.0% to 100.0%) | 100.0% | 100.0% |
| Method signatures kept, all runs | 282 of 282 (100.0%) | 94 of 94 (100.0%) | 94 of 94 (100.0%) |
| Median time per fix | 7.3 s | 10.4 s | 8.8 s |
| Requests (errors, skipped by a cap) | 282 (0, 0) | 94 (0, 0) | 94 (0, 0) |
| Tokens in / out | 408984 / 595952 | 136328 / 141122 | 136328 / 158770 |
| Cost, all runs | $0.3389 | $3.3678 | $1.8604 |
| Price assumed (per million tokens) | $0.10 in, $0.50 out | $4.00 in, $20.00 out | $2.00 in, $10.00 out |
| Price source | https://platform.claude.com/docs/en/about-claude/pricing (read 2026-12-12) | https://platform.claude.com/docs/en/about-claude/pricing (read 2026-12-12) | https://platform.claude.com/docs/en/about-claude/pricing (read 2026-12-12) |
| Compiled with javac | no, parsed only | no, parsed only | no, parsed only |
| Run on | 2026-12-12 | 2026-12-12 | 2026-12-12 |

A fix passes when the rewritten file parses (and compiles, where javac was used), the original finding is no longer reported, and no new finding appears. The stricter check also needs every class and method to still be there, no callable method to change its signature, the values that flowed into the query to still be used, the secret value to be gone from the file, and one dynamic SQL call fewer than before. Request errors count as failed fixes. Passing means the scanner is satisfied and the code builds. It does not prove the code is secure.

The 95% interval is a Wilson interval on the pooled pass rate that counts each finding once, however many runs there were, because runs on the same finding are not independent.
