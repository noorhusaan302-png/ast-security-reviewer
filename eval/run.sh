#!/usr/bin/env bash
# Runs the evaluation on the labelled corpus in eval/corpus.
#
#   eval/run.sh                               detection numbers only (no model, no cost)
#   eval/run.sh --backend anthropic           fixes from Claude (needs ANTHROPIC_API_KEY)
#   eval/run.sh --backend ollama              fixes from the local model (needs Ollama running)
#   eval/run.sh --backend anthropic,ollama    both, side by side
#   eval/run.sh --backend mock                canned answers, to test the pipeline
#   eval/run.sh --backend anthropic --runs 3 --parallel 4      three runs, four requests at a time
#   eval/run.sh --owasp DIR --out eval/results/owasp --backend anthropic
#                                             the OWASP Benchmark SQL injection cases instead
#
# Results go to eval/results. See EvalCli.java for every option.
set -euo pipefail
cd "$(dirname "$0")/.."

JAR=target/ast-reviewer-1.0.0.jar
if [ ! -f "$JAR" ] || [ -n "$(find src/main pom.xml -newer "$JAR" -print -quit)" ]; then
  mvn -q -B -DskipTests package
fi

exec java -cp "$JAR" -Dloader.main=com.reviewer.eval.EvalCli \
  org.springframework.boot.loader.launch.PropertiesLauncher "$@"
