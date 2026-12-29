package com.reviewer.model;

public record Finding(
    String ruleName,
    String severity,
    int lineNumber,
    String message,
    String codeSnippet,
    String cwe,
    String confidence
) {
    /** For rules that do not rate their own findings: the CWE follows from the rule. */
    public Finding(String ruleName, String severity, int lineNumber, String message, String codeSnippet) {
        this(ruleName, severity, lineNumber, message, codeSnippet, cweFor(ruleName), "MEDIUM");
    }

    private static String cweFor(String ruleName) {
        return switch (ruleName) {
            case "SQL_INJECTION_RISK" -> "CWE-89";
            case "HARDCODED_SECRET" -> "CWE-798";
            case "COMMAND_INJECTION" -> "CWE-78";
            case "PATH_TRAVERSAL" -> "CWE-22";
            case "WEAK_CRYPTO" -> "CWE-327";
            case "WEAK_HASH" -> "CWE-328";
            case "WEAK_RANDOM" -> "CWE-330";
            default -> "";
        };
    }

    @Override
    public String toString() {
        return String.format("[%s] Line %d (%s): %s\n--> Code: %s\n",
                severity, lineNumber, ruleName, message, codeSnippet.trim());
    }
}
