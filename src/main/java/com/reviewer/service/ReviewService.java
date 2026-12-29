package com.reviewer.service;

import com.github.javaparser.ast.CompilationUnit;
import com.reviewer.engine.FixValidator;
import com.reviewer.engine.LlmClient;
import com.reviewer.engine.LlmClients;
import com.reviewer.engine.SourceParser;
import com.reviewer.model.Finding;
import com.reviewer.visitors.Rules;
import org.springframework.stereotype.Service;

import java.util.*;

@Service
public class ReviewService {

    /** Null unless a model was asked for: by default no source code leaves the service. */
    private final LlmClient llmClient;

    public ReviewService() {
        this(LlmClients.fromEnvIfConfigured());
    }

    public ReviewService(LlmClient llmClient) {
        this.llmClient = llmClient;
    }

    public record ReviewResult(Finding finding, String suggestedFix, boolean isValid) {}

    /** Findings plus the reasons, if any, that the analysis was only partial. */
    public record Review(List<ReviewResult> results, Set<String> incomplete) {}

    public List<ReviewResult> reviewSourceCode(String javaSource) {
        return review(javaSource).results();
    }

    public Review review(String javaSource) {
        CompilationUnit cu;
        try {
            cu = SourceParser.parse(javaSource);
        } catch (Exception | StackOverflowError e) {
            throw new IllegalArgumentException("Java source could not be parsed", e);
        }

        Rules.Outcome outcome = Rules.scan(cu, Rules.Options.defaults());
        List<ReviewResult> results = new ArrayList<>();
        for (Finding finding : outcome.findings()) {
            results.add(remediate(withoutSourceText(finding)));
        }

        Set<String> incomplete = outcome.skippedMethods() == 0
                ? Set.of()
                : Set.of(outcome.skippedMethods() + " method(s) or rule(s) not analyzed");
        return new Review(results, incomplete);
    }

    /**
     * Data-flow messages quote the path the value took (variable names and source expressions).
     * The webhook does not echo source, so it reports the rule without that trail.
     */
    private static Finding withoutSourceText(Finding f) {
        if (!Set.of(Rules.SQL, Rules.COMMAND, Rules.PATH).contains(f.ruleName())) return f;
        return new Finding(f.ruleName(), f.severity(), f.lineNumber(),
                "Untrusted or dynamic data may reach a sensitive call on this line.",
                f.codeSnippet(), f.cwe(), f.confidence());
    }

    private ReviewResult remediate(Finding finding) {
        // A credential is never sent to a model, even redacted: the advice does not depend on the code
        if (llmClient == null || finding.ruleName().equals(Rules.SECRET)) {
            return new ReviewResult(finding, Rules.fixHint(finding.ruleName()), false);
        }
        try {
            String fix = FixValidator.cleanCode(llmClient.getFix(finding.ruleName(), finding.codeSnippet()));
            return new ReviewResult(finding, fix, FixValidator.isValidJavaSnippet(fix));
        } catch (Exception ex) {
            org.slf4j.LoggerFactory.getLogger(ReviewService.class).warn("Remediation failed for {}: {}",
                    finding.ruleName(), ex.getClass().getSimpleName());
            return new ReviewResult(finding, Rules.fixHint(finding.ruleName()), false);
        }
    }
}
