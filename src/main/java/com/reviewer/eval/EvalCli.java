package com.reviewer.eval;

import com.reviewer.engine.AnthropicClient;
import com.reviewer.engine.LlmClient;
import com.reviewer.engine.OllamaClient;
import com.reviewer.eval.EvalRunner.Budget;
import com.reviewer.eval.EvalRunner.Detection;
import com.reviewer.eval.EvalRunner.FixResult;
import com.reviewer.eval.EvalRunner.FixRun;
import com.reviewer.eval.EvalRunner.Limits;
import com.reviewer.eval.ModelPricing.Price;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Measures the scanner and the fix suggestions on the labelled corpus in eval/corpus.
 *
 * Usage: EvalCli [options]
 *   --backend LIST      backends to ask for fixes, comma separated: anthropic, ollama, mock.
 *                       With no backend only the detection numbers are measured (no model, no cost).
 *   --model ID          Claude model (default: ANTHROPIC_MODEL or claude-sonnet-5-5)
 *   --ollama-model NAME local model (default: OLLAMA_MODEL or qwen2.5-coder:1.5b)
 *   --corpus DIR        corpus folder (default eval/corpus)
 *   --owasp DIR         use the SQL injection cases of a local clone of the OWASP Benchmark instead.
 *                       Its files need a servlet classpath, so fixes are parsed but not compiled,
 *                       and rewritten files are not saved (they are GPL-licensed).
 *   --runs N            repeat each backend N times (default 1) to see how much results vary
 *   --parallel N        requests in flight at once (default 1)
 *   --out DIR           where results go (default eval/results)
 *   --max-cost USD      stop before API spend passes this (default 2.50)
 *   --max-requests N    stop after this many requests in total (default 100)
 *   --input-price USD   price per million input tokens, for a model not in the built-in table
 *   --output-price USD  price per million output tokens
 *   --no-javac          only parse the rewritten files, do not compile them
 *   --report-only       rebuild RESULTS.md from the JSON files already in the results folder
 *
 * The Claude API key is read from the ANTHROPIC_API_KEY environment variable.
 * Exit code: 0 = finished, 2 = bad usage or missing setup.
 */
public class EvalCli {

    public static void main(String[] args) {
        System.exit(run(args));
    }

    /** Separate from main so tests can call it without the JVM exiting. */
    public static int run(String[] args) {
        Map<String, String> opts = new HashMap<>();
        List<String> flags = new ArrayList<>();
        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            if (a.equals("--no-javac") || a.equals("--report-only")) {
                flags.add(a);
            } else if (a.startsWith("--") && i + 1 < args.length) {
                opts.put(a, args[++i]);
            } else {
                System.err.println("Unknown or incomplete option: " + a);
                System.err.println("Usage: EvalCli [--backend anthropic,ollama,mock] [--model ID] [--ollama-model NAME]"
                        + " [--corpus DIR | --owasp DIR] [--out DIR] [--runs N] [--parallel N]"
                        + " [--max-cost USD] [--max-requests N]"
                        + " [--input-price USD --output-price USD] [--no-javac] [--report-only]");
                return 2;
            }
        }

        Path corpusDir = Path.of(opts.getOrDefault("--corpus", "eval/corpus"));
        Path outDir = Path.of(opts.getOrDefault("--out", "eval/results"));

        try {
            if (flags.contains("--report-only")) {
                System.out.println(Files.readString(EvalReport.writeMarkdown(outDir)));
                return 0;
            }

            double maxCost = Double.parseDouble(opts.getOrDefault("--max-cost", "2.50"));
            int maxRequests = Integer.parseInt(opts.getOrDefault("--max-requests", "100"));
            int runs = Integer.parseInt(opts.getOrDefault("--runs", "1"));
            int parallel = Integer.parseInt(opts.getOrDefault("--parallel", "1"));
            boolean owasp = opts.containsKey("--owasp");
            Limits limits = new Limits(maxRequests, maxCost, !owasp && !flags.contains("--no-javac"));
            Budget budget = new Budget();

            EvalCorpus corpus = owasp ? EvalCorpus.loadOwasp(Path.of(opts.get("--owasp"))) : EvalCorpus.load(corpusDir);
            Detection detection = EvalRunner.detect(corpus);
            EvalReport.writeDetection(outDir, corpus, detection);
            System.out.printf("Corpus: %d files, %d labelled vulnerabilities. Caught %d, missed %d, false alarms %d.%n",
                    corpus.cases().size(), corpus.vulnerabilityCount(), detection.overall().caught(),
                    detection.overall().missed(), detection.overall().falseAlarms());

            String backends = opts.getOrDefault("--backend", "");
            for (String backend : backends.split(",")) {
                backend = backend.strip().toLowerCase();
                if (backend.isEmpty()) continue;

                LlmClient client;
                int maxOutputTokens = 0;
                switch (backend) {
                    case "mock" -> client = new MockLlmClient();
                    case "ollama" -> client = new OllamaClient(
                            opts.getOrDefault("--ollama-model", envOr("OLLAMA_MODEL", OllamaClient.DEFAULT_MODEL)));
                    case "anthropic", "claude" -> {
                        String key = System.getenv("ANTHROPIC_API_KEY");
                        if (key == null || key.isBlank()) {
                            System.err.println("ANTHROPIC_API_KEY is not set. Export it and run again.");
                            return 2;
                        }
                        AnthropicClient anthropic = new AnthropicClient(key,
                                opts.getOrDefault("--model", envOr("ANTHROPIC_MODEL", AnthropicClient.DEFAULT_MODEL)),
                                AnthropicClient.DEFAULT_BASE_URL, AnthropicClient.DEFAULT_MAX_TOKENS,
                                System.getenv("ANTHROPIC_WORKSPACE_ID"));
                        maxOutputTokens = anthropic.maxTokens();
                        client = anthropic;
                    }
                    default -> {
                        System.err.println("Unknown backend '" + backend + "'. Use anthropic, ollama or mock.");
                        return 2;
                    }
                }

                Optional<Price> price = price(client, opts);
                if (price.isEmpty()) {
                    System.err.println("No built-in price for model '" + client.model() + "', so the spend cap cannot"
                            + " be enforced. Pass --input-price and --output-price (USD per million tokens) from "
                            + ModelPricing.SOURCE_URL);
                    return 2;
                }

                System.out.printf("%n== %s %s ==%n", client.provider(), client.model());
                if ("mock".equals(client.provider())) {
                    System.out.println("MOCK backend: canned answers for testing the pipeline. Not a model result.");
                } else {
                    System.out.printf("Price assumed: $%.2f per million input tokens, $%.2f per million output tokens"
                                    + " (%s)%n", price.get().inputPerMTok(), price.get().outputPerMTok(),
                            price.get().source());
                    System.out.printf("Caps: at most %d requests and $%.2f.%n", maxRequests, maxCost);
                }

                for (int run = 1; run <= runs; run++) {
                    FixRun fixRun = EvalRunner.runFixes(detection.targets(), client, price.get(), maxOutputTokens,
                            limits, budget, run, parallel);
                    long passed = fixRun.results().stream().filter(r -> r.status().equals("PASS")).count();
                    for (FixResult r : fixRun.results()) {
                        if (r.status().equals("PASS")) continue;
                        System.out.printf("  %-7s %s:%d %s%s%n", r.status(), r.file(), r.line(), r.rule(),
                                r.detail() == null || r.detail().isEmpty() ? "" : "  (" + r.detail() + ")");
                    }
                    System.out.printf("Run %d of %d: %d of %d passed. Spent so far: $%.4f in %d requests.%n",
                            run, runs, passed, fixRun.results().size(), budget.spent(), budget.requests());
                    if (limits.useJavac() && !fixRun.javacUsed()) {
                        System.out.println("No Java compiler found (running on a JRE?), so fixes were only parsed.");
                    }
                    System.out.println("Saved " + EvalReport.writeFixRun(outDir, corpus, fixRun, !owasp));
                }
            }

            Path report = EvalReport.writeMarkdown(outDir);
            System.out.println();
            System.out.println(Files.readString(report));
            System.out.println("Saved " + report);
            return 0;
        } catch (NumberFormatException e) {
            System.err.println("Not a number: " + e.getMessage());
            return 2;
        } catch (Exception e) {
            System.err.println("Evaluation failed: " + e.getMessage());
            return 2;
        }
    }

    private static Optional<Price> price(LlmClient client, Map<String, String> opts) {
        if ("anthropic".equals(client.provider())
                && opts.containsKey("--input-price") && opts.containsKey("--output-price")) {
            return Optional.of(new Price(Double.parseDouble(opts.get("--input-price")),
                    Double.parseDouble(opts.get("--output-price")), "given on the command line"));
        }
        return ModelPricing.forModel(client.provider(), client.model());
    }

    private static String envOr(String name, String fallback) {
        String value = System.getenv(name);
        return value == null || value.isBlank() ? fallback : value.strip();
    }
}
