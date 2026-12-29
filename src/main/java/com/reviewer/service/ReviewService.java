package com.reviewer.service;

import com.github.javaparser.ast.CompilationUnit;
import com.reviewer.engine.SourceParser;
import com.reviewer.model.Finding;
import com.reviewer.visitors.HardcodedSecretVisitor;
import com.reviewer.visitors.SqlInjectionVisitor;
import org.springframework.stereotype.Service;

import java.util.*;

@Service
public class ReviewService {


    public record ReviewResult(Finding finding, String suggestedFix, boolean isValid) {}

    /** Findings plus the reasons, if any, that the analysis was only partial. */
    public record Review(List<ReviewResult> results, Set<String> incomplete) {}

    public List<ReviewResult> reviewSourceCode(String javaSource) {
        return review(javaSource).results();
    }

    public Review review(String javaSource) {
        List<ReviewResult> results = new ArrayList<>();

        CompilationUnit cu;
        try {
            cu = SourceParser.parse(javaSource);
        } catch (Exception | StackOverflowError e) {
            throw new IllegalArgumentException("Java source could not be parsed", e);
        }

        List<Finding> findings = new ArrayList<>();
        new HardcodedSecretVisitor().visit(cu, findings);
        var sql = new SqlInjectionVisitor();
        sql.visit(cu, findings);

        for (Finding finding : findings) {
            String guidance = finding.ruleName().equals("HARDCODED_SECRET")
                ? "Review whether this is a real credential. If so, rotate it and load it from a secret manager."
                : "Review data flow into this query; parameterize values and validate identifiers where applicable.";
            results.add(new ReviewResult(finding, guidance, false));
        }

        return new Review(results, sql.incomplete());
    }
}
