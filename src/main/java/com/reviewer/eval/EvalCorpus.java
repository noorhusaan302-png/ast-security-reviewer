package com.reviewer.eval;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

/**
 * The labelled evaluation set: small Java files plus labels.json, which says for each
 * file which rule should fire on which line. A file with no labels is a clean file
 * and nothing should be flagged in it.
 *
 * loadOwasp() reads the OWASP Benchmark instead. Its answer key only says whether a whole
 * file is vulnerable, so those labels match a finding on any line.
 */
public record EvalCorpus(Path root, List<Case> cases, boolean fileLevel) {

    /** One real vulnerability: the rule that should catch it and the line it starts on (0 = any line). */
    public record Label(String rule, int line) {}

    public record Case(String id, String file, String source, List<Label> labels) {
        public String fileName() {
            return Path.of(file).getFileName().toString();
        }
    }

    public static EvalCorpus load(Path root) throws IOException {
        Path labelsFile = root.resolve("labels.json");
        if (!Files.isRegularFile(labelsFile)) {
            throw new IOException("No labels.json in " + root);
        }
        JsonNode json = new ObjectMapper().readTree(Files.readString(labelsFile));
        List<Case> cases = new ArrayList<>();
        for (JsonNode node : json.path("cases")) {
            String file = node.path("file").asText();
            List<Label> labels = new ArrayList<>();
            for (JsonNode v : node.path("vulnerabilities")) {
                labels.add(new Label(v.path("rule").asText(), v.path("line").asInt()));
            }
            String source = Files.readString(root.resolve(file));
            cases.add(new Case(node.path("id").asText(), file, source, List.copyOf(labels)));
        }
        return new EvalCorpus(root, List.copyOf(cases), false);
    }

    /**
     * The SQL injection test cases of a local clone of github.com/OWASP-Benchmark/BenchmarkJava.
     * Ground truth is the benchmark's own expectedresults CSV.
     */
    public static EvalCorpus loadOwasp(Path benchmarkRoot) throws IOException {
        Path key;
        try (Stream<Path> files = Files.list(benchmarkRoot)) {
            key = files.filter(p -> p.getFileName().toString().matches("expectedresults-.*\\.csv"))
                    .findFirst().orElseThrow(() -> new IOException("No expectedresults-*.csv in " + benchmarkRoot));
        }
        Path sources = benchmarkRoot.resolve("src/main/java/org/owasp/benchmark/testcode");
        List<Case> cases = new ArrayList<>();
        for (String line : Files.readAllLines(key)) {
            String[] row = line.split(",");
            if (line.startsWith("#") || row.length < 3 || !row[1].strip().equals("sqli")) continue;
            String name = row[0].strip();
            boolean real = row[2].strip().equalsIgnoreCase("true");
            String file = "src/main/java/org/owasp/benchmark/testcode/" + name + ".java";
            String source = Files.readString(sources.resolve(name + ".java"));
            cases.add(new Case(name, file, source, real ? List.of(new Label("SQL_INJECTION_RISK", 0)) : List.of()));
        }
        return new EvalCorpus(benchmarkRoot, List.copyOf(cases), true);
    }

    public int vulnerabilityCount() {
        return cases.stream().mapToInt(c -> c.labels().size()).sum();
    }

    public long cleanFileCount() {
        return cases.stream().filter(c -> c.labels().isEmpty()).count();
    }
}
