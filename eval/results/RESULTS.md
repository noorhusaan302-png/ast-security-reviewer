# Evaluation results

Written by the evaluation runner (`eval/run.sh`). Do not edit by hand.

## Detection (AST rules only, no model)

Corpus: 285 files, 179 labelled vulnerabilities, 109 files with nothing to find. Run on 2026-12-12.

| Rule | Real vulnerabilities | Caught | Missed | False alarms | Precision | Recall |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| SQL_INJECTION_RISK | 95 | 61 | 34 | 22 | 61 of 83 (73.5%) | 61 of 95 (64.2%) |
| HARDCODED_SECRET | 84 | 38 | 46 | 11 | 38 of 49 (77.6%) | 38 of 84 (45.2%) |
| **Both rules** | 179 | 99 | 80 | 33 | 99 of 132 (75.0%) | 99 of 179 (55.3%) |

Files with nothing to find that were flagged anyway: 33 of 109.
A finding counts as caught only when both the rule and the line match the label.

## Fix quality

|  | anthropic claude-haiku-5-5 | anthropic claude-opus-5-5 | anthropic claude-sonnet-5-5 |
| :--- | ---: | ---: | ---: |
| Runs | 3 | 3 | 3 |
| Findings fixed per run | 99 | 99 | 99 |
| Fixes passing, mean of runs (lowest to highest run) | 97.0% (97.0% to 97.0%) | 95.6% (94.9% to 96.0%) | 96.3% (96.0% to 97.0%) |
| 95% interval for the pass rate | 91.5% to 99.0% | 89.6% to 98.2% | 90.5% to 98.6% |
| Fixes passing, SQL_INJECTION_RISK, all runs | 174 of 183 (95.1%) | 173 of 183 (94.5%) | 173 of 183 (94.5%) |
| Fixes passing, HARDCODED_SECRET, all runs | 114 of 114 (100.0%) | 111 of 114 (97.4%) | 113 of 114 (99.1%) |
| Findings fixed in every run | 96 of 99 (97.0%) | 94 of 99 (94.9%) | 94 of 99 (94.9%) |
| Passing the stricter check, mean of runs (lowest to highest) | 88.9% (87.9% to 89.9%) | 88.9% (88.9% to 88.9%) | 89.9% (89.9% to 89.9%) |
| Method signatures kept, all runs | 296 of 297 (99.7%) | 297 of 297 (100.0%) | 297 of 297 (100.0%) |
| Median time per fix | 2.3 s | 4.5 s | 3.4 s |
| Requests (errors, skipped by a cap) | 297 (0, 0) | 297 (0, 0) | 297 (0, 0) |
| Tokens in / out | 117762 / 180385 | 117762 / 161668 | 117762 / 150070 |
| Cost, all runs | $0.1020 | $3.7044 | $1.7362 |
| Price assumed (per million tokens) | $0.10 in, $0.50 out | $4.00 in, $20.00 out | $2.00 in, $10.00 out |
| Price source | https://platform.claude.com/docs/en/about-claude/pricing (read 2026-12-12) | https://platform.claude.com/docs/en/about-claude/pricing (read 2026-12-12) | https://platform.claude.com/docs/en/about-claude/pricing (read 2026-12-12) |
| Compiled with javac | yes | yes | yes |
| Run on | 2026-12-12 | 2026-12-12 | 2026-12-12 |

A fix passes when the rewritten file parses (and compiles, where javac was used), the original finding is no longer reported, and no new finding appears. The stricter check also needs every class and method to still be there, no callable method to change its signature, the values that flowed into the query to still be used, the secret value to be gone from the file, and one dynamic SQL call fewer than before. Request errors count as failed fixes. Passing means the scanner is satisfied and the code builds. It does not prove the code is secure.

The 95% interval is a Wilson interval on the pooled pass rate that counts each finding once, however many runs there were, because runs on the same finding are not independent.
