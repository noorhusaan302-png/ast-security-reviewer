package com.reviewer.eval;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.reviewer.eval.EvalRunner.Counts;
import com.reviewer.eval.EvalRunner.Detection;
import com.reviewer.eval.EvalRunner.FixResult;
import com.reviewer.eval.EvalRunner.FixRun;
import com.reviewer.eval.EvalRunner.Spot;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;

/**
 * Writes the evaluation results as JSON (one file per run) and builds RESULTS.md from
 * whatever JSON files are in the results folder. Building the table from the files means
 * a Claude run and an Ollama run made at different times, or on different machines, end up
 * side by side. Repeated runs of the same model are averaged into one column.
 */
public final class EvalReport {

    private EvalReport() {}

    private static final ObjectMapper JSON = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    // ---------- JSON ----------

    public static Path writeDetection(Path outDir, EvalCorpus corpus, Detection d) throws IOException {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("generated", LocalDate.now().toString());
        root.put("corpus", corpusInfo(corpus));
        root.put("matching", corpus.fileLevel() ? "file" : "line");
        Map<String, Object> rules = new LinkedHashMap<>();
        for (Map.Entry<String, Counts> e : d.byRule().entrySet()) rules.put(e.getKey(), counts(e.getValue()));
        root.put("byRule", rules);
        root.put("overall", counts(d.overall()));
        root.put("cleanFiles", d.cleanFiles());
        root.put("cleanFilesFlagged", d.cleanFilesFlagged());
        root.put("missed", spots(d.missed()));
        root.put("falseAlarms", spots(d.falseAlarms()));

        Files.createDirectories(outDir);
        Path file = outDir.resolve("detection.json");
        Files.writeString(file, JSON.writeValueAsString(root) + "\n");
        return file;
    }

    public static Path writeFixRun(Path outDir, EvalCorpus corpus, FixRun run, boolean savePatches)
            throws IOException {
        String runName = runName(run.provider(), run.model()) + "-run" + run.run();
        boolean mock = "mock".equals(run.provider());

        Map<String, Object> root = new LinkedHashMap<>();
        root.put("generated", LocalDate.now().toString());
        root.put("provider", run.provider());
        root.put("model", run.model());
        root.put("run", run.run());
        root.put("mock", mock);
        if (mock) root.put("note", "Canned answers used to test the pipeline. Not a model result.");
        root.put("corpus", corpusInfo(corpus));

        Map<String, Object> price = new LinkedHashMap<>();
        price.put("inputUsdPerMTok", run.price().inputPerMTok());
        price.put("outputUsdPerMTok", run.price().outputPerMTok());
        price.put("source", run.price().source());
        root.put("price", price);

        Map<String, Object> limits = new LinkedHashMap<>();
        limits.put("maxRequests", run.limits().maxRequests());
        limits.put("maxCostUsd", run.limits().maxCostUsd());
        root.put("limits", limits);
        root.put("javacUsed", run.javacUsed());

        root.put("summary", summary(run, corpus.vulnerabilityCount()));

        List<Map<String, Object>> fixes = new ArrayList<>();
        for (FixResult r : run.results()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("case", r.caseId());
            m.put("file", r.file());
            m.put("rule", r.rule());
            m.put("line", r.line());
            m.put("status", r.status());
            m.put("detail", r.detail());
            if (r.score() != null) {
                m.put("parses", r.score().parses());
                m.put("compiles", r.score().compiles());
                m.put("originalFindingGone", r.score().targetGone());
                m.put("newFindings", r.score().newFindings());
                m.put("structureKept", r.score().structureKept());
                m.put("signatureKept", r.score().signatureKept());
                m.put("inputsKept", r.score().inputsKept());
                m.put("secretRemoved", r.score().secretRemoved());
                m.put("strictSqlClean", r.score().strictSqlClean());
                m.put("strictPass", r.score().strictPassed());
            }
            m.put("latencyMs", r.latencyMs());
            m.put("inputTokens", r.inputTokens());
            m.put("outputTokens", r.outputTokens());
            m.put("costUsd", r.costUsd());
            fixes.add(m);
        }
        root.put("fixes", fixes);

        Files.createDirectories(outDir);
        Path file = outDir.resolve("fix-" + runName + ".json");
        Files.writeString(file, JSON.writeValueAsString(root) + "\n");

        // Keep every rewritten file so a result can be checked by hand
        Path patchDir = outDir.resolve("patches").resolve(runName);
        for (FixResult r : run.results()) {
            if (!savePatches || r.patched() == null) continue;
            Path target = patchDir.resolve(r.file() + ".L" + r.line() + ".txt");
            Files.createDirectories(target.getParent());
            Files.writeString(target, r.patched() + "\n");
        }
        return file;
    }

    static String runName(String provider, String model) {
        return (provider + "-" + model).replaceAll("[^A-Za-z0-9._-]", "_");
    }

    private static Map<String, Object> corpusInfo(EvalCorpus corpus) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("files", corpus.cases().size());
        m.put("vulnerabilities", corpus.vulnerabilityCount());
        m.put("cleanFiles", corpus.cleanFileCount());
        return m;
    }

    private static Map<String, Object> counts(Counts c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("realVulnerabilities", c.caught() + c.missed());
        m.put("caught", c.caught());
        m.put("missed", c.missed());
        m.put("falseAlarms", c.falseAlarms());
        m.put("precision", c.precision());
        m.put("recall", c.recall());
        return m;
    }

    private static List<Map<String, Object>> spots(List<Spot> spots) {
        List<Map<String, Object>> list = new ArrayList<>();
        for (Spot s : spots) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("case", s.caseId());
            m.put("file", s.file());
            m.put("rule", s.rule());
            m.put("line", s.line());
            list.add(m);
        }
        return list;
    }

    static Map<String, Object> summary(FixRun run, int labelledVulnerabilities) {
        Map<String, Object> byRule = new LinkedHashMap<>();
        for (String rule : EvalRunner.RULES) {
            List<FixResult> forRule = run.results().stream().filter(r -> r.rule().equals(rule)).toList();
            byRule.put(rule, passCounts(forRule));
        }

        List<Long> latencies = run.results().stream()
                .filter(r -> r.score() != null).map(FixResult::latencyMs).sorted().toList();

        Map<String, Object> m = new LinkedHashMap<>();
        m.put("byRule", byRule);
        m.put("overall", passCounts(run.results()));
        m.put("labelledVulnerabilities", labelledVulnerabilities);
        m.put("requests", run.results().stream().filter(r -> !r.status().equals("SKIPPED")).count());
        m.put("errors", run.results().stream().filter(r -> r.status().equals("ERROR")).count());
        m.put("skipped", run.results().stream().filter(r -> r.status().equals("SKIPPED")).count());
        m.put("medianLatencyMs", median(latencies));
        m.put("inputTokens", run.results().stream().mapToLong(FixResult::inputTokens).sum());
        m.put("outputTokens", run.results().stream().mapToLong(FixResult::outputTokens).sum());
        m.put("costUsd", run.results().stream().mapToDouble(FixResult::costUsd).sum());
        return m;
    }

    /** Errors count as failed fixes. Skipped findings were never tried, so they are left out. */
    private static Map<String, Object> passCounts(List<FixResult> results) {
        long attempted = results.stream().filter(r -> !r.status().equals("SKIPPED")).count();
        long passed = results.stream().filter(r -> r.status().equals("PASS")).count();
        long strict = results.stream().filter(r -> r.score() != null && r.score().strictPassed()).count();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("attempted", attempted);
        m.put("passed", passed);
        m.put("strictPassed", strict);
        m.put("passRate", attempted == 0 ? null : (double) passed / attempted);
        return m;
    }

    static Long median(List<Long> sorted) {
        if (sorted.isEmpty()) return null;
        int n = sorted.size();
        return n % 2 == 1 ? sorted.get(n / 2) : (sorted.get(n / 2 - 1) + sorted.get(n / 2)) / 2;
    }

    // ---------- markdown ----------

    /** Rebuilds RESULTS.md from detection.json and every fix-*.json in the folder. */
    public static Path writeMarkdown(Path outDir) throws IOException {
        StringBuilder md = new StringBuilder();
        md.append("# Evaluation results\n\n");
        md.append("Written by the evaluation runner (`eval/run.sh`). Do not edit by hand.\n\n");

        Path detectionFile = outDir.resolve("detection.json");
        if (Files.isRegularFile(detectionFile)) {
            JsonNode d = JSON.readTree(Files.readString(detectionFile));
            JsonNode corpus = d.path("corpus");
            boolean fileLevel = "file".equals(d.path("matching").asText());
            md.append("## Detection (AST rules only, no model)\n\n");
            md.append(String.format("Corpus: %d files, %d labelled vulnerabilities, %d files with nothing to find. Run on %s.%n%n",
                    corpus.path("files").asInt(), corpus.path("vulnerabilities").asInt(),
                    corpus.path("cleanFiles").asInt(), d.path("generated").asText()));
            md.append("| Rule | Real vulnerabilities | Caught | Missed | False alarms | Precision | Recall |\n");
            md.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: |\n");
            d.path("byRule").fields().forEachRemaining(e -> md.append(detectionRow(e.getKey(), e.getValue())));
            md.append(detectionRow("**Both rules**", d.path("overall")));
            md.append(String.format("%nFiles with nothing to find that were flagged anyway: %d of %d.%n",
                    d.path("cleanFilesFlagged").asInt(), d.path("cleanFiles").asInt()));
            md.append(fileLevel
                    ? "The answer key is per file, so a finding counts as caught when the rule fires anywhere in a vulnerable file.\n\n"
                    : "A finding counts as caught only when both the rule and the line match the label.\n\n");
        }

        // one column per backend and model, with all of its runs
        Map<String, List<JsonNode>> byModel = new TreeMap<>();
        if (Files.isDirectory(outDir)) {
            try (Stream<Path> files = Files.list(outDir)) {
                for (Path p : files.filter(f -> f.getFileName().toString().matches("fix-.*\\.json")).sorted().toList()) {
                    JsonNode run = JSON.readTree(Files.readString(p));
                    byModel.computeIfAbsent(run.path("provider").asText() + " " + run.path("model").asText(),
                            k -> new ArrayList<>()).add(run);
                }
            }
        }

        md.append("## Fix quality\n\n");
        if (byModel.isEmpty()) {
            md.append("Not run yet.\n");
        } else {
            md.append(fixTable(new ArrayList<>(byModel.values())));
            md.append("\nA fix passes when the rewritten file parses (and compiles, where javac was used), the original "
                    + "finding is no longer reported, and no new finding appears. The stricter check also needs every "
                    + "class and method to still be there, no callable method to change its signature, the values that "
                    + "flowed into the query to still be used, the secret value to be gone from the file, and one "
                    + "dynamic SQL call fewer than before. Request errors count as failed fixes. "
                    + "Passing means the scanner is satisfied and the code builds. It does not prove the code is secure.\n"
                    + "\nThe 95% interval is a Wilson interval on the pooled pass rate that counts each finding once, "
                    + "however many runs there were, because runs on the same finding are not independent.\n");
            if (byModel.values().stream().anyMatch(runs -> runs.get(0).path("mock").asBoolean())) {
                md.append("\nThe mock column is canned answers used to test the pipeline. It is not a model result.\n");
            }
        }

        Files.createDirectories(outDir);
        Path file = outDir.resolve("RESULTS.md");
        Files.writeString(file, md.toString());
        return file;
    }

    private static String detectionRow(String name, JsonNode c) {
        return String.format(Locale.ROOT, "| %s | %d | %d | %d | %d | %s | %s |%n",
                name, c.path("realVulnerabilities").asInt(), c.path("caught").asInt(), c.path("missed").asInt(),
                c.path("falseAlarms").asInt(),
                ratio(c.path("caught").asInt(), c.path("caught").asInt() + c.path("falseAlarms").asInt()),
                ratio(c.path("caught").asInt(), c.path("realVulnerabilities").asInt()));
    }

    /** Everything the table needs about one model, added up over its runs. */
    private static final class ModelStats {
        String title;
        int runs;
        int findings;                 // most findings tried in one run
        final List<Double> passRates = new ArrayList<>();
        final List<Double> strictRates = new ArrayList<>();
        int attempted, passed, strict, parsed, signatureKept, errors, skipped;
        final Map<String, int[]> byRule = new LinkedHashMap<>();     // rule -> {attempted, passed}
        final Map<String, int[]> perFinding = new LinkedHashMap<>(); // finding -> {attempted, passed}
        final List<Long> latencies = new ArrayList<>();
        long inputTokens, outputTokens;
        double cost;
        JsonNode first;
    }

    private static ModelStats stats(List<JsonNode> runs) {
        ModelStats st = new ModelStats();
        st.first = runs.get(0);
        st.title = (st.first.path("mock").asBoolean() ? "MOCK, not a model: " : "")
                + st.first.path("provider").asText() + " " + st.first.path("model").asText();
        st.runs = runs.size();
        for (JsonNode run : runs) {
            int attempted = 0, passed = 0, strict = 0;
            for (JsonNode f : run.path("fixes")) {
                String status = f.path("status").asText();
                if (status.equals("SKIPPED")) {
                    st.skipped++;
                    continue;
                }
                attempted++;
                if (status.equals("ERROR")) st.errors++;
                boolean pass = status.equals("PASS");
                if (pass) passed++;
                if (f.path("strictPass").asBoolean()) strict++;
                if (f.path("parses").asBoolean()) {
                    st.parsed++;
                    if (f.path("signatureKept").asBoolean()) st.signatureKept++;
                }
                if (f.has("parses")) st.latencies.add(f.path("latencyMs").asLong());
                int[] rule = st.byRule.computeIfAbsent(f.path("rule").asText(), k -> new int[2]);
                rule[0]++;
                if (pass) rule[1]++;
                String key = f.path("file").asText() + ":" + f.path("line").asInt() + ":" + f.path("rule").asText();
                int[] finding = st.perFinding.computeIfAbsent(key, k -> new int[2]);
                finding[0]++;
                if (pass) finding[1]++;
                st.inputTokens += f.path("inputTokens").asLong();
                st.outputTokens += f.path("outputTokens").asLong();
                st.cost += f.path("costUsd").asDouble();
            }
            st.attempted += attempted;
            st.passed += passed;
            st.strict += strict;
            st.findings = Math.max(st.findings, attempted);
            if (attempted > 0) {
                st.passRates.add((double) passed / attempted);
                st.strictRates.add((double) strict / attempted);
            }
        }
        Collections.sort(st.latencies);
        return st;
    }

    private static String fixTable(List<List<JsonNode>> models) {
        List<ModelStats> all = models.stream().map(EvalReport::stats).toList();
        List<String[]> rows = new ArrayList<>();
        rows.add(row("", all, st -> st.title));
        rows.add(row("Runs", all, st -> String.valueOf(st.runs)));
        rows.add(row("Findings fixed per run", all, st -> String.valueOf(st.findings)));
        rows.add(row("Fixes passing, mean of runs (lowest to highest run)", all, st -> meanAndRange(st.passRates)));
        rows.add(row("95% interval for the pass rate", all, st -> wilson(st.passed, st.attempted, st.findings)));
        for (String rule : EvalRunner.RULES) {
            rows.add(row("Fixes passing, " + rule + ", all runs", all, st -> {
                int[] c = st.byRule.getOrDefault(rule, new int[2]);
                return ratio(c[1], c[0]);
            }));
        }
        rows.add(row("Findings fixed in every run", all, st -> ratio(
                (int) st.perFinding.values().stream().filter(c -> c[0] == st.runs && c[1] == c[0]).count(),
                st.perFinding.size())));
        rows.add(row("Passing the stricter check, mean of runs (lowest to highest)", all, st -> meanAndRange(st.strictRates)));
        rows.add(row("Method signatures kept, all runs", all, st -> ratio(st.signatureKept, st.parsed)));
        rows.add(row("Median time per fix", all, st -> st.latencies.isEmpty() ? "n/a"
                : String.format(Locale.ROOT, "%.1f s", median(st.latencies) / 1000.0)));
        rows.add(row("Requests (errors, skipped by a cap)", all, st -> String.format("%d (%d, %d)",
                st.attempted, st.errors, st.skipped)));
        rows.add(row("Tokens in / out", all, st -> st.inputTokens + " / " + st.outputTokens));
        rows.add(row("Cost, all runs", all, st -> String.format(Locale.ROOT, "$%.4f", st.cost)));
        rows.add(row("Price assumed (per million tokens)", all, st -> String.format(Locale.ROOT, "$%.2f in, $%.2f out",
                st.first.path("price").path("inputUsdPerMTok").asDouble(),
                st.first.path("price").path("outputUsdPerMTok").asDouble())));
        rows.add(row("Price source", all, st -> st.first.path("price").path("source").asText()));
        rows.add(row("Compiled with javac", all, st -> st.first.path("javacUsed").asBoolean() ? "yes" : "no, parsed only"));
        rows.add(row("Run on", all, st -> st.first.path("generated").asText()));

        StringBuilder md = new StringBuilder();
        for (int i = 0; i < rows.size(); i++) {
            md.append("| ").append(String.join(" | ", rows.get(i))).append(" |\n");
            if (i == 0) {
                md.append("| :--- |").append(" ---: |".repeat(all.size())).append("\n");
            }
        }
        return md.toString();
    }

    private interface Cell {
        String of(ModelStats stats);
    }

    private static String[] row(String label, List<ModelStats> all, Cell cell) {
        String[] cells = new String[all.size() + 1];
        cells[0] = label;
        for (int i = 0; i < all.size(); i++) cells[i + 1] = cell.of(all.get(i));
        return cells;
    }

    /** "97.3% (96.4% to 98.2%)" */
    static String meanAndRange(List<Double> rates) {
        if (rates.isEmpty()) return "n/a";
        double mean = rates.stream().mapToDouble(Double::doubleValue).average().orElse(0);
        double min = Collections.min(rates), max = Collections.max(rates);
        if (rates.size() == 1) return String.format(Locale.ROOT, "%.1f%%", 100 * mean);
        return String.format(Locale.ROOT, "%.1f%% (%.1f%% to %.1f%%)", 100 * mean, 100 * min, 100 * max);
    }

    /** Wilson 95% interval for passed/attempted, with the sample size capped at the number of findings. */
    static String wilson(int passed, int attempted, int findings) {
        if (attempted == 0 || findings == 0) return "n/a";
        double p = (double) passed / attempted;
        double n = findings;
        double z = 1.96;
        double centre = (p + z * z / (2 * n)) / (1 + z * z / n);
        double half = z * Math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n);
        return String.format(Locale.ROOT, "%.1f%% to %.1f%%", 100 * Math.max(0, centre - half),
                100 * Math.min(1, centre + half));
    }

    /** "12 of 15 (80.0%)" */
    static String ratio(int part, int whole) {
        if (whole == 0) return "n/a";
        return String.format(Locale.ROOT, "%d of %d (%.1f%%)", part, whole, 100.0 * part / whole);
    }
}
