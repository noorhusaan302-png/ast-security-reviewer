package com.reviewer.eval;

import com.reviewer.engine.FixValidator;
import com.reviewer.engine.LlmClient;
import com.reviewer.engine.LlmReply;
import com.reviewer.eval.EvalCorpus.Case;
import com.reviewer.eval.EvalCorpus.Label;
import com.reviewer.eval.FixScorer.FixScore;
import com.reviewer.eval.ModelPricing.Price;
import com.reviewer.model.Finding;
import com.reviewer.visitors.Rules;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/**
 * Runs the two halves of the evaluation.
 *
 * detect():   scans every corpus file and compares the findings with the labels.
 *             A finding counts as correct only when its rule and line both match a label
 *             (for the OWASP Benchmark, whose answer key is per file, the rule and the file).
 * runFixes(): for every correctly detected vulnerability, asks a backend to rewrite the file,
 *             scores the answer with FixScorer and records time, tokens and cost.
 */
public final class EvalRunner {

    private EvalRunner() {}

    /**
     * The rules the labelled corpus covers, in the order they appear in reports. The newer
     * data-flow rules (command injection, path traversal, weak crypto) still run in the scanner,
     * but stay out of the scored eval until the corpus has labelled cases for them.
     */
    public static final List<String> RULES = List.of(Rules.SQL, Rules.SECRET);

    public record Counts(int caught, int falseAlarms, int missed) {
        public double precision() {
            return caught + falseAlarms == 0 ? 0.0 : (double) caught / (caught + falseAlarms);
        }
        public double recall() {
            return caught + missed == 0 ? 0.0 : (double) caught / (caught + missed);
        }
    }

    /** A place in the corpus: used to list what was missed and what was wrongly flagged. */
    public record Spot(String caseId, String file, String rule, int line) {}

    /** A correctly detected vulnerability, which the fix stage will try to repair. */
    public record Target(Case testCase, Finding finding) {}

    public record Detection(
        Map<String, Counts> byRule,
        Counts overall,
        List<Spot> missed,
        List<Spot> falseAlarms,
        List<Target> targets,
        int cleanFiles,
        int cleanFilesFlagged
    ) {}

    public record Limits(int maxRequests, double maxCostUsd, boolean useJavac) {}

    public record FixResult(
        String caseId, String file, String rule, int line,
        String status,             // PASS, FAIL, ERROR or SKIPPED
        String detail,             // why it failed, errored or was skipped
        FixScore score,            // null unless status is PASS or FAIL
        long latencyMs, long inputTokens, long outputTokens, double costUsd,
        String patched             // the rewritten file, null if there was no answer
    ) {}

    public record FixRun(String provider, String model, int run, Price price, Limits limits,
                         boolean javacUsed, List<FixResult> results) {}

    /** Requests and money used so far. Shared by every run of one command so the caps cover all of them. */
    public static final class Budget {
        private double spent;
        private double reserved;
        private int requests;
        private int errorsInARow;
        private String stopReason;

        public synchronized double spent() {
            return spent;
        }

        public synchronized int requests() {
            return requests;
        }

        /** Returns null if the request may go ahead, otherwise the reason it may not. */
        synchronized String reserve(double worstCase, Limits limits) {
            if (stopReason == null) {
                if (requests >= limits.maxRequests()) {
                    stopReason = "request cap of " + limits.maxRequests() + " reached";
                } else if (spent + reserved + worstCase > limits.maxCostUsd()) {
                    stopReason = String.format("spend cap of $%.2f would be exceeded", limits.maxCostUsd());
                } else if (errorsInARow >= 3) {
                    stopReason = "stopped after 3 failed requests in a row";
                }
            }
            if (stopReason != null) return stopReason;
            requests++;
            reserved += worstCase;
            return null;
        }

        synchronized void settle(double worstCase, double actualCost, boolean error) {
            reserved -= worstCase;
            spent += actualCost;
            errorsInARow = error ? errorsInARow + 1 : 0;
        }
    }

    // ---------- detection ----------

    public static Detection detect(EvalCorpus corpus) {
        Map<String, int[]> tally = new LinkedHashMap<>();   // rule -> {caught, falseAlarms, missed}
        for (String rule : RULES) tally.put(rule, new int[3]);

        List<Spot> missed = new ArrayList<>();
        List<Spot> falseAlarms = new ArrayList<>();
        List<Target> targets = new ArrayList<>();
        int cleanFiles = 0, cleanFilesFlagged = 0;

        for (Case c : corpus.cases()) {
            List<Finding> findings = FixScorer.scan(c.source());
            List<Label> unmatched = new ArrayList<>(c.labels());

            for (Finding f : findings) {
                Label hit = null;
                for (Label label : unmatched) {
                    if (label.rule().equals(f.ruleName()) && (label.line() <= 0 || label.line() == f.lineNumber())) {
                        hit = label;
                        break;
                    }
                }
                int[] t = tally.computeIfAbsent(f.ruleName(), k -> new int[3]);
                if (hit != null) {
                    unmatched.remove(hit);
                    t[0]++;
                    targets.add(new Target(c, f));
                } else {
                    t[1]++;
                    falseAlarms.add(new Spot(c.id(), c.file(), f.ruleName(), f.lineNumber()));
                }
            }
            for (Label label : unmatched) {
                tally.computeIfAbsent(label.rule(), k -> new int[3])[2]++;
                missed.add(new Spot(c.id(), c.file(), label.rule(), label.line()));
            }
            if (c.labels().isEmpty()) {
                cleanFiles++;
                if (!findings.isEmpty()) cleanFilesFlagged++;
            }
        }

        Map<String, Counts> byRule = new LinkedHashMap<>();
        int caught = 0, wrong = 0, miss = 0;
        for (Map.Entry<String, int[]> e : tally.entrySet()) {
            int[] t = e.getValue();
            byRule.put(e.getKey(), new Counts(t[0], t[1], t[2]));
            caught += t[0];
            wrong += t[1];
            miss += t[2];
        }
        return new Detection(byRule, new Counts(caught, wrong, miss), missed, falseAlarms, targets,
                cleanFiles, cleanFilesFlagged);
    }

    // ---------- fixes ----------

    /** The request sent to every backend. The whole file goes in and the whole file comes back. */
    public static String fixPrompt(Case c, Finding finding, boolean jdkOnly) {
        return """
            You are an automated Java code remediation tool.
            A static analyzer flagged a security issue in the file below.

            Rule: %s
            Line: %d
            Message: %s
            Flagged code: %s

            File %s:
            ```java
            %s
            ```

            Rewrite the file so that this issue is fixed.
            Keep the class name, every method signature and the behaviour the same. %s
            Reply with the complete corrected file inside one ```java code block and nothing else.
            """.formatted(finding.ruleName(), finding.lineNumber(), finding.message(),
                finding.codeSnippet().strip(), c.fileName(), c.source().strip(),
                jdkOnly ? "Use only classes from the JDK." : "Do not add any new library dependency.");
    }

    public static FixRun runFixes(List<Target> targets, LlmClient client, Price price,
                                  int maxOutputTokens, Limits limits) {
        return runFixes(targets, client, price, maxOutputTokens, limits, new Budget(), 1, 1);
    }

    /**
     * @param maxOutputTokens the most output tokens one request can be billed for, used to make
     *                        sure the next request cannot push the run over the spend cap
     * @param budget          shared by every run of one command
     * @param run             1, 2, 3... when the same evaluation is repeated
     * @param parallel        how many requests may be in flight at once
     */
    public static FixRun runFixes(List<Target> targets, LlmClient client, Price price, int maxOutputTokens,
                                  Limits limits, Budget budget, int run, int parallel) {
        boolean javacUsed = limits.useJavac() && FixScorer.javacAvailable();
        ExecutorService pool = Executors.newFixedThreadPool(Math.max(1, parallel));
        List<Future<FixResult>> futures = new ArrayList<>();
        for (Target target : targets) {
            futures.add(pool.submit(() -> fixOne(target, client, price, maxOutputTokens, limits, budget)));
        }
        pool.shutdown();

        List<FixResult> results = new ArrayList<>();
        for (int i = 0; i < futures.size(); i++) {
            Target t = targets.get(i);
            try {
                results.add(futures.get(i).get());
            } catch (Exception e) {
                if (e instanceof InterruptedException) Thread.currentThread().interrupt();
                results.add(new FixResult(t.testCase().id(), t.testCase().file(), t.finding().ruleName(),
                        t.finding().lineNumber(), "ERROR", String.valueOf(e.getMessage()), null, 0, 0, 0, 0, null));
            }
        }
        return new FixRun(client.provider(), client.model(), run, price, limits, javacUsed, results);
    }

    private static FixResult fixOne(Target target, LlmClient client, Price price, int maxOutputTokens,
                                    Limits limits, Budget budget) {
        Case c = target.testCase();
        Finding f = target.finding();
        String prompt = fixPrompt(c, f, limits.useJavac());

        // Rough upper bound for this request: about 3 characters per token, plus a full-length answer
        double worstCase = price.cost(prompt.length() / 3 + 100, maxOutputTokens);
        String stop = budget.reserve(worstCase, limits);
        if (stop != null) {
            return new FixResult(c.id(), c.file(), f.ruleName(), f.lineNumber(), "SKIPPED", stop, null, 0, 0, 0, 0, null);
        }

        long start = System.nanoTime();
        LlmReply reply;
        try {
            reply = client.complete(prompt);
        } catch (Exception e) {
            budget.settle(worstCase, 0, true);
            long ms = (System.nanoTime() - start) / 1_000_000;
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
            return new FixResult(c.id(), c.file(), f.ruleName(), f.lineNumber(),
                    "ERROR", String.valueOf(e.getMessage()), null, ms, 0, 0, 0, null);
        }
        long latencyMs = (System.nanoTime() - start) / 1_000_000;
        double cost = price.cost(reply.inputTokens(), reply.outputTokens());
        budget.settle(worstCase, cost, false);

        String patched = FixValidator.cleanCode(reply.text());
        FixScore score;
        synchronized (FixScorer.class) {   // the parser configuration and javac are shared
            score = FixScorer.score(c.fileName(), c.source(), f, patched, limits.useJavac());
        }
        return new FixResult(c.id(), c.file(), f.ruleName(), f.lineNumber(),
                score.passed() ? "PASS" : "FAIL", score.failReason(), score,
                latencyMs, reply.inputTokens(), reply.outputTokens(), cost, patched);
    }
}
