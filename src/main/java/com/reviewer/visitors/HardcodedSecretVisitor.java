package com.reviewer.visitors;

import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import com.github.javaparser.ast.visitor.VoidVisitorAdapter;
import com.reviewer.model.Finding;

import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Flags string literals that look like hardcoded credentials, either because the
 * variable name sounds like a secret (password, apiKey, token...) or because the
 * value itself looks like a key (AWS access key ID, PEM private key).
 * Values loaded at runtime (System.getenv, config lookups) and empty strings are ignored.
 * So are strings that only name a secret (config keys, header names, messages): see SecretHeuristics.
 * The literal is never copied into the finding. Findings in test sources or on metadata-like
 * names are reported as INFO.
 */
public class HardcodedSecretVisitor extends VoidVisitorAdapter<List<Finding>> {

    private static final Set<String> SUSPICIOUS_NAMES = Set.of(
        "password", "passwd", "secret", "apikey", "api_key", "token", "auth_token",
        "accesskey", "access_key", "privatekey", "private_key", "credential"
    );

    // AWS access key IDs and PEM private key headers are secrets no matter what the variable is called
    private static final Pattern AWS_ACCESS_KEY = Pattern.compile("^(AKIA|ASIA)[0-9A-Z]{16}$");
    private static final Pattern PRIVATE_KEY_PEM = Pattern.compile("-----BEGIN [A-Z ]*PRIVATE KEY-----");

    private static boolean isLikelyMetadata(String name) {
        return name.endsWith("_key") || name.endsWith("_header") || name.contains("placeholder") || name.contains("example");
    }

    @Override
    public void visit(VariableDeclarator declarator, List<Finding> findings) {
        super.visit(declarator, findings);

        if (declarator.getInitializer().isEmpty()) return;
        if (!(declarator.getInitializer().get() instanceof StringLiteralExpr literal)) return;

        String value = literal.getValue();
        if (value.isBlank()) return; // "" is a placeholder, not a credential

        String varName = declarator.getNameAsString().toLowerCase(Locale.ROOT);
        boolean suspiciousName = SUSPICIOUS_NAMES.stream().anyMatch(varName::contains);
        boolean suspiciousValue = AWS_ACCESS_KEY.matcher(value).matches()
                || PRIVATE_KEY_PEM.matcher(value).find();

        // A secret-sounding name is not enough: PASSWORD_KEY = "password" is a config key, not a leak
        boolean nameOnlyFalseAlarm = !suspiciousValue
                && SecretHeuristics.looksLikeNameNotSecret(declarator.getNameAsString(), value);

        if ((suspiciousName || suspiciousValue) && !nameOnlyFalseAlarm) {
            int line = declarator.getBegin().map(pos -> pos.line).orElse(-1);
            boolean fixture = declarator.findCompilationUnit().flatMap(unit -> unit.getStorage())
                    .map(storage -> storage.getPath().toString().matches("(?i).*/(?:test|tests|testFixtures|dockerTest|qa)/.*"))
                    .orElse(false);
            boolean weak = !suspiciousValue && (fixture || isLikelyMetadata(varName));
            findings.add(new Finding(
                "HARDCODED_SECRET",
                weak ? "INFO" : "MEDIUM",
                line,
                "Possible hardcoded credential detected in variable '" + declarator.getNameAsString()
                        + "'; verify context and rotate real credentials.",
                declarator.getNameAsString() + " = [REDACTED]",
                "CWE-798",
                weak ? "LOW" : "MEDIUM"
            ));
        }
    }
}
