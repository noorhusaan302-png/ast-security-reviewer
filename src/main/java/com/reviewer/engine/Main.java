package com.reviewer.engine;

import com.github.javaparser.ast.CompilationUnit;
import com.reviewer.model.Finding;
import com.reviewer.visitors.Rules;
import com.reviewer.visitors.HardcodedSecretVisitor;
import com.reviewer.visitors.FlowSqlVisitor;

import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public class Main {
    public static void main(String[] args) throws Exception {
        if (args.length == 0) {
            System.out.println("Usage: java -jar ast-reviewer.jar <path-to-target.java>");
            return;
        }

        File file = new File(args[0]);
        if (!file.exists()) {
            System.err.println("File not found: " + args[0]);
            return;
        }

        if (file.isDirectory()) {
            var index = new ProjectIndex(Integer.getInteger("reviewer.maxProjectFiles", 10_000),
                Long.getLong("reviewer.maxProjectBytes", 64L * 1024 * 1024));
            index.index(file.toPath());
            if (Boolean.getBoolean("reviewer.reportCallGraph")) {
                var graph = ProjectCallGraph.build(index, Integer.getInteger("reviewer.maxGraphCalls", 100_000));
                System.out.println("Partial call graph: " + graph.edges().size() + " edges, " + graph.unresolvedCalls() + " unresolved calls.");
            }
            for (var diagnostic : index.diagnostics())
                System.err.println("Scan error: " + diagnostic.file() + ": " + diagnostic.message());
            int reported = index.diagnostics().size(), failed = 0, partial = 0;
            var units = index.units().entrySet().iterator();
            while (units.hasNext()) {
                Path path = null;
                try {
                    var entry = units.next();
                    path = entry.getKey();
                    List<Finding> findings = new ArrayList<>();
                    var sql = new FlowSqlVisitor(index);
                    entry.getValue().accept(sql, findings);
                    entry.getValue().accept(new HardcodedSecretVisitor(), findings);
                    for (Finding finding : findings)
                        System.out.println(path + ":" + finding.lineNumber() + " [" + finding.severity() + "] " + finding.message());
                    if (!sql.incomplete().isEmpty()) {
                        partial++;
                        System.err.println("Partial analysis: " + path + ": " + String.join(", ", sql.incomplete()));
                    }
                } catch (RuntimeException | StackOverflowError e) {
                    // One unreadable or pathological file must not hide results for the rest.
                    failed++;
                    System.err.println("Scan error: " + (path == null ? "changed or unreadable file" : path) + ": "
                        + e.getClass().getSimpleName());
                }
            }
            for (var diagnostic : index.diagnostics().subList(reported, index.diagnostics().size()))
                System.err.println("Scan error: " + diagnostic.file() + ": " + diagnostic.message());
            System.out.println("Indexed " + index.indexedTypes() + " types; " + (index.diagnostics().size() + failed)
                + " file errors; " + partial + " files partially analyzed.");
            return;
        }

        System.out.println("==================================================");
        System.out.println("  AST REVIEWER & AI REMEDIATION ENGINE");
        System.out.println("==================================================\n");
        System.out.println("Scanning AST for: " + file.getName() + " ...\n");

        CompilationUnit cu = SourceParser.parse(file.toPath());
        Rules.Outcome outcome = Rules.scan(cu, Rules.Options.defaults());
        List<Finding> findings = outcome.findings();

        if (outcome.skippedMethods() > 0)
            System.out.println("WARNING: analysis was partial (" + outcome.skippedMethods() + " method(s) or rule(s) skipped).");

        if (findings.isEmpty()) {
            System.out.println("No security findings detected in AST.");
            return;
        }

        LlmClient llm = LlmClients.fromEnvIfConfigured();
        System.out.println("Found " + findings.size() + " review lead(s). Confirm each finding manually.");
        if (llm == null) System.out.println("Set LLM_PROVIDER (ollama or anthropic) to also ask a model for fixes.");

        for (Finding f : findings) {
            System.out.println("--------------------------------------------------");
            System.out.println("[" + f.severity() + "] Line " + f.lineNumber() + " (" + f.ruleName() + "): " + f.message());
            System.out.println("--> Code: " + f.codeSnippet() + "\n");
            if (llm == null || f.ruleName().equals(Rules.SECRET)) {
                System.out.println(Rules.fixHint(f.ruleName()));
                continue;
            }
            System.out.println("Generating remediation via " + llm.provider() + " (" + llm.model() + ")...");
            String rawFix = llm.getFix(f.ruleName(), f.codeSnippet());
            if (FixValidator.isValidJavaSnippet(rawFix)) {
                System.out.println("[AST VALIDATION PASSED] Proposed Fix:\n" + FixValidator.cleanCode(rawFix) + "\n");
            } else {
                System.out.println("[AST VALIDATION FAILED] AI suggested syntactically invalid Java:\n" + rawFix + "\n");
            }
        }
    }
}
