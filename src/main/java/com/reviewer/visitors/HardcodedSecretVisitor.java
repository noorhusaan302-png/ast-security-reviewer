package com.reviewer.visitors;

import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import com.github.javaparser.ast.visitor.VoidVisitorAdapter;
import com.reviewer.model.Finding;

import java.util.List;
import java.util.Locale;
import java.util.Set;

public class HardcodedSecretVisitor extends VoidVisitorAdapter<List<Finding>> {

    private static final Set<String> SUSPICIOUS_NAMES = Set.of(
        "password", "passwd", "secret", "apikey", "api_key", "token", "auth_token"
    );

    private static boolean isLikelyMetadata(String name) {
        return name.endsWith("_key") || name.endsWith("_header") || name.contains("placeholder") || name.contains("example");
    }

    @Override
    public void visit(VariableDeclarator declarator, List<Finding> findings) {
        super.visit(declarator, findings);

        String varName = declarator.getNameAsString().toLowerCase(Locale.ROOT);

        boolean isSuspiciousName = SUSPICIOUS_NAMES.stream().anyMatch(varName::contains);

        if (isSuspiciousName && declarator.getInitializer().isPresent()) {
            if (declarator.getInitializer().get() instanceof StringLiteralExpr literal) {
                String value = literal.asString();
                if (value.isBlank() || value.equals("<token>") || value.equals("<password>")
                    || (varName.endsWith("_key") && value.matches("(?i)password|passwd|secret|token|api[_-]?key"))
                    || (varName.startsWith("key_") && value.equalsIgnoreCase(varName.substring(4)))) return;
                boolean fixture = declarator.findCompilationUnit().flatMap(unit -> unit.getStorage())
                    .map(storage -> storage.getPath().toString().matches("(?i).*/(?:test|tests|testFixtures|dockerTest|qa)/.*"))
                    .orElse(false);
                int line = declarator.getBegin().map(pos -> pos.line).orElse(-1);
                findings.add(new Finding(
                    "HARDCODED_SECRET",
                    fixture || isLikelyMetadata(varName) ? "INFO" : "MEDIUM",
                    line,
                    "String literal assigned to credential-like variable '" + declarator.getNameAsString() + "'; verify context and rotate real credentials.",
                    declarator.getNameAsString() + " = [REDACTED]",
                    "CWE-798", fixture || isLikelyMetadata(varName) ? "LOW" : "MEDIUM"
                ));
            }
        }
    }
}
