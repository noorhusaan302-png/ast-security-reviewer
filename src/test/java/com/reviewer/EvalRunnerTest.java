package com.reviewer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.javaparser.StaticJavaParser;
import com.reviewer.engine.LlmClient;
import com.reviewer.engine.LlmReply;
import com.reviewer.eval.EvalCli;
import com.reviewer.eval.EvalCorpus;
import com.reviewer.eval.EvalRunner;
import com.reviewer.eval.EvalRunner.Detection;
import com.reviewer.eval.EvalRunner.FixRun;
import com.reviewer.eval.EvalRunner.Limits;
import com.reviewer.eval.MockLlmClient;
import com.reviewer.eval.ModelPricing;
import com.reviewer.eval.ModelPricing.Price;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/** Detection scoring, the fix loop with its caps, and the real corpus in eval/corpus. */
public class EvalRunnerTest {

    private static final String SQL_BAD =
        "import java.sql.*;\n"
      + "public class Bad {\n"
      + "  ResultSet run(Statement stmt, String name) throws SQLException {\n"
      + "    return stmt.executeQuery(\"SELECT * FROM t WHERE n = '\" + name + \"'\");\n"
      + "  }\n"
      + "}\n";

    private static final String SECRET_BAD =
        "public class Keys {\n"
      + "  String apiKey = \"k-123456-abcdef\";\n"
      + "}\n";

    private static final String MISSED =
        "public class Missed {\n"
      + "  String pwd = \"Winter2024!\";\n"
      + "}\n";

    private static final String FALSE_ALARM =
        "public class Region {\n"
      + "  String secretsRegion = \"us-east-1\";\n"
      + "}\n";

    private static final String CLEAN = "public class Good {\n  int add(int a, int b) { return a + b; }\n}\n";

    /** Five files: two caught, one missed, one false alarm, one clean. */
    private static EvalCorpus smallCorpus(Path dir) throws Exception {
        Files.writeString(dir.resolve("Bad.java"), SQL_BAD);
        Files.writeString(dir.resolve("Keys.java"), SECRET_BAD);
        Files.writeString(dir.resolve("Missed.java"), MISSED);
        Files.writeString(dir.resolve("Region.java"), FALSE_ALARM);
        Files.writeString(dir.resolve("Good.java"), CLEAN);
        Files.writeString(dir.resolve("labels.json"), """
            {"cases": [
              {"id": "a", "file": "Bad.java", "vulnerabilities": [{"rule": "SQL_INJECTION_RISK", "line": 4}]},
              {"id": "b", "file": "Keys.java", "vulnerabilities": [{"rule": "HARDCODED_SECRET", "line": 2}]},
              {"id": "c", "file": "Missed.java", "vulnerabilities": [{"rule": "HARDCODED_SECRET", "line": 2}]},
              {"id": "d", "file": "Region.java", "vulnerabilities": []},
              {"id": "e", "file": "Good.java", "vulnerabilities": []}
            ]}
            """);
        return EvalCorpus.load(dir);
    }

    private static final Limits NO_LIMITS = new Limits(100, 100.0, true);

    // ---------- detection ----------

    @Test void detect_CountsCaughtMissedAndFalseAlarms(@TempDir Path dir) throws Exception {
        Detection d = EvalRunner.detect(smallCorpus(dir));

        assertEquals(2, d.overall().caught());
        assertEquals(1, d.overall().missed());
        assertEquals(1, d.overall().falseAlarms());
        assertEquals(2.0 / 3.0, d.overall().precision(), 1e-9);
        assertEquals(2.0 / 3.0, d.overall().recall(), 1e-9);

        assertEquals(1, d.byRule().get("SQL_INJECTION_RISK").caught());
        assertEquals(1, d.byRule().get("HARDCODED_SECRET").caught());
        assertEquals(1, d.byRule().get("HARDCODED_SECRET").missed());
        assertEquals(1, d.byRule().get("HARDCODED_SECRET").falseAlarms());

        assertEquals("c", d.missed().get(0).caseId());
        assertEquals("d", d.falseAlarms().get(0).caseId());
        assertEquals(2, d.cleanFiles());
        assertEquals(1, d.cleanFilesFlagged());
        assertEquals(2, d.targets().size(), "only correctly detected findings go on to the fix stage");
    }

    @Test void detect_RightRuleOnTheWrongLine_IsAMissAndAFalseAlarm(@TempDir Path dir) throws Exception {
        Files.writeString(dir.resolve("Keys.java"), SECRET_BAD);
        Files.writeString(dir.resolve("labels.json"),
            "{\"cases\": [{\"id\": \"a\", \"file\": \"Keys.java\", "
          + "\"vulnerabilities\": [{\"rule\": \"HARDCODED_SECRET\", \"line\": 3}]}]}");

        Detection d = EvalRunner.detect(EvalCorpus.load(dir));

        assertEquals(0, d.overall().caught());
        assertEquals(1, d.overall().missed());
        assertEquals(1, d.overall().falseAlarms());
    }

    // ---------- fix loop ----------

    @Test void runFixes_Mock_ScoresEveryDetectedFinding(@TempDir Path dir) throws Exception {
        EvalCorpus corpus = smallCorpus(dir);
        Detection d = EvalRunner.detect(corpus);

        FixRun run = EvalRunner.runFixes(d.targets(), new MockLlmClient(), ModelPricing.FREE_LOCAL, 0, NO_LIMITS);

        assertEquals("mock", run.provider());
        assertEquals(2, run.results().size());
        // the mock's first SQL answer is a constant query and its secret answer is System.getenv
        assertTrue(run.results().stream().allMatch(r -> r.status().equals("PASS")));
        assertFalse(run.results().get(0).score().strictPassed(), "a constant query drops the input");
        assertTrue(run.results().get(1).score().strictPassed());
        assertTrue(run.results().stream().allMatch(r -> r.costUsd() == 0.0));
    }

    /** Answers every prompt with the same text and reports fixed token counts. */
    private static final class FixedAnswer implements LlmClient {
        private final String answer;
        int calls = 0;

        FixedAnswer(String answer) {
            this.answer = answer;
        }

        @Override public String provider() { return "anthropic"; }
        @Override public String model() { return "test-model"; }

        @Override public LlmReply complete(String prompt) {
            calls++;
            if (answer == null) throw new RuntimeException("Anthropic API failed with status code: 401");
            return new LlmReply(answer, 1000, 500);
        }
    }

    @Test void runFixes_AddsUpTokensAndCostFromThePrice(@TempDir Path dir) throws Exception {
        Detection d = EvalRunner.detect(smallCorpus(dir));
        Price price = new Price(2.00, 10.00, "test");

        FixRun run = EvalRunner.runFixes(d.targets(), new FixedAnswer("not java"), price, 4096, NO_LIMITS);

        // 1000 input tokens at $2/M + 500 output tokens at $10/M = $0.007 per request
        assertEquals(0.007, run.results().get(0).costUsd(), 1e-9);
        assertEquals(1000L, run.results().get(0).inputTokens());
        assertEquals("FAIL", run.results().get(0).status());
        assertEquals("patched file does not parse", run.results().get(0).detail());
    }

    @Test void runFixes_SpendCap_StopsBeforeTheRequestThatCouldExceedIt(@TempDir Path dir) throws Exception {
        Detection d = EvalRunner.detect(smallCorpus(dir));
        Price price = new Price(2.00, 10.00, "test");
        FixedAnswer client = new FixedAnswer("not java");

        // Worst case for one request is about $0.042 (4096 output tokens). The first really costs $0.007,
        // so a second one could reach $0.049 and a cap of $0.045 allows exactly one.
        FixRun run = EvalRunner.runFixes(d.targets(), client, price, 4096, new Limits(100, 0.045, true));

        assertEquals(1, client.calls);
        assertEquals("FAIL", run.results().get(0).status());
        assertEquals("SKIPPED", run.results().get(1).status());
        assertTrue(run.results().get(1).detail().contains("spend cap"));
    }

    @Test void runFixes_RequestCap_IsRespected(@TempDir Path dir) throws Exception {
        Detection d = EvalRunner.detect(smallCorpus(dir));
        FixedAnswer client = new FixedAnswer("not java");

        FixRun run = EvalRunner.runFixes(d.targets(), client, ModelPricing.FREE_LOCAL, 0, new Limits(1, 100.0, true));

        assertEquals(1, client.calls);
        assertEquals("SKIPPED", run.results().get(1).status());
        assertTrue(run.results().get(1).detail().contains("request cap"));
    }

    @Test void runFixes_ZeroBudget_MakesNoRequests(@TempDir Path dir) throws Exception {
        Detection d = EvalRunner.detect(smallCorpus(dir));
        FixedAnswer client = new FixedAnswer("not java");

        EvalRunner.runFixes(d.targets(), client, new Price(2.00, 10.00, "test"), 4096, new Limits(100, 0.0, true));

        assertEquals(0, client.calls);
    }

    @Test void runFixes_RequestError_IsRecordedNotThrown(@TempDir Path dir) throws Exception {
        Detection d = EvalRunner.detect(smallCorpus(dir));

        FixRun run = EvalRunner.runFixes(d.targets(), new FixedAnswer(null), ModelPricing.FREE_LOCAL, 0, NO_LIMITS);

        assertEquals("ERROR", run.results().get(0).status());
        assertTrue(run.results().get(0).detail().contains("401"));
    }

    @Test void prompt_ContainsTheFindingAndTheWholeFile(@TempDir Path dir) throws Exception {
        Detection d = EvalRunner.detect(smallCorpus(dir));
        String prompt = EvalRunner.fixPrompt(d.targets().get(0).testCase(), d.targets().get(0).finding(), true);

        assertTrue(prompt.contains("Rule: SQL_INJECTION_RISK"));
        assertTrue(prompt.contains("Line: 4"));
        assertTrue(prompt.contains("File Bad.java:"));
        assertTrue(prompt.contains("public class Bad {"));
    }

    // ---------- pricing ----------

    @Test void pricing_KnownModelsHaveAPrice_UnknownOnesDoNot() {
        assertEquals(2.00, ModelPricing.forModel("anthropic", "claude-sonnet-5-5").get().inputPerMTok(), 1e-9);
        assertEquals(10.00, ModelPricing.forModel("anthropic", "claude-sonnet-5-5").get().outputPerMTok(), 1e-9);
        assertTrue(ModelPricing.forModel("anthropic", "some-future-model").isEmpty());
        assertEquals(0.0, ModelPricing.forModel("ollama", "qwen2.5-coder:1.5b").get().cost(5000, 5000), 1e-9);
    }

    // ---------- command line, end to end with the mock ----------

    @Test void cli_MockRun_WritesJsonAndALabelledTable(@TempDir Path dir) throws Exception {
        Path corpusDir = Files.createDirectories(dir.resolve("corpus"));
        Path outDir = dir.resolve("results");
        smallCorpus(corpusDir);

        int exit = EvalCli.run(new String[] {
            "--backend", "mock", "--corpus", corpusDir.toString(), "--out", outDir.toString()});

        assertEquals(0, exit);
        ObjectMapper json = new ObjectMapper();
        JsonNode detection = json.readTree(Files.readString(outDir.resolve("detection.json")));
        assertEquals(2, detection.path("overall").path("caught").asInt());
        assertEquals(1, detection.path("overall").path("missed").asInt());

        JsonNode fixes = json.readTree(Files.readString(outDir.resolve("fix-mock-canned-answers-run1.json")));
        assertTrue(fixes.path("mock").asBoolean());
        assertEquals(2, fixes.path("fixes").size());
        assertEquals(2, fixes.path("summary").path("overall").path("passed").asInt());
        assertEquals(3, fixes.path("summary").path("labelledVulnerabilities").asInt());

        String table = Files.readString(outDir.resolve("RESULTS.md"));
        assertTrue(table.contains("MOCK, not a model"));
        assertTrue(table.contains("2 of 2 (100.0%)"));
        assertTrue(Files.isDirectory(outDir.resolve("patches")));
    }

    @Test void cli_NoBackend_OnlyMeasuresDetection(@TempDir Path dir) throws Exception {
        Path corpusDir = Files.createDirectories(dir.resolve("corpus"));
        Path outDir = dir.resolve("results");
        smallCorpus(corpusDir);

        assertEquals(0, EvalCli.run(new String[] {"--corpus", corpusDir.toString(), "--out", outDir.toString()}));

        assertTrue(Files.exists(outDir.resolve("detection.json")));
        assertTrue(Files.readString(outDir.resolve("RESULTS.md")).contains("Not run yet."));
    }

    @Test void cli_UnknownBackend_IsAUsageError(@TempDir Path dir) throws Exception {
        Path corpusDir = Files.createDirectories(dir.resolve("corpus"));
        smallCorpus(corpusDir);

        assertEquals(2, EvalCli.run(new String[] {
            "--backend", "gpt", "--corpus", corpusDir.toString(), "--out", dir.resolve("o").toString()}));
    }

    // ---------- the real corpus ----------

    @Test void realCorpus_IsWellFormed() throws Exception {
        EvalCorpus corpus = EvalCorpus.load(Path.of("eval/corpus"));

        assertTrue(corpus.cases().size() >= 40, "at least 40 cases");
        Set<String> ids = new HashSet<>();
        for (EvalCorpus.Case c : corpus.cases()) {
            assertTrue(ids.add(c.id()), "duplicate id " + c.id());
            StaticJavaParser.parse(c.source());   // throws if a fixture is not valid Java
            long lines = c.source().lines().count();
            for (EvalCorpus.Label label : c.labels()) {
                assertTrue(EvalRunner.RULES.contains(label.rule()), c.file() + " has unknown rule " + label.rule());
                assertTrue(label.line() >= 1 && label.line() <= lines, c.file() + " label line out of range");
            }
        }
        for (String rule : EvalRunner.RULES) {
            long count = corpus.cases().stream().flatMap(c -> c.labels().stream())
                    .filter(l -> l.rule().equals(rule)).count();
            assertTrue(count >= 10, "at least 10 labelled cases for " + rule);
        }
        assertTrue(corpus.cleanFileCount() >= 10, "at least 10 files with nothing to find");
    }
}
