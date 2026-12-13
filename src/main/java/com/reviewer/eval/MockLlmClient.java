package com.reviewer.eval;

import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.NodeList;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.NameExpr;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import com.reviewer.engine.LlmClient;
import com.reviewer.engine.LlmReply;

import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A stand-in backend for testing the evaluation pipeline without a model or a network.
 * It is NOT a model and its pass rate says nothing about fix quality.
 *
 * Secrets are replaced with System.getenv(...). SQL findings rotate through three canned
 * answers so every scoring path gets exercised: a constant query (passes the scan, fails
 * the stricter check), the file unchanged (fails) and broken Java (fails).
 */
public class MockLlmClient implements LlmClient {

    private static final Pattern FILE_BLOCK = Pattern.compile("```java\\n([\\s\\S]*?)\\n```");
    private static final Pattern RULE = Pattern.compile("(?m)^Rule: (\\S+)$");
    private static final Pattern LINE = Pattern.compile("(?m)^Line: (\\d+)$");
    private static final Set<String> SQL_METHODS = Set.of("executeQuery", "executeUpdate", "execute");

    private int sqlCalls = 0;

    @Override
    public String provider() {
        return "mock";
    }

    @Override
    public String model() {
        return "canned-answers";
    }

    @Override
    public LlmReply complete(String prompt) {
        Matcher file = FILE_BLOCK.matcher(prompt);
        Matcher rule = RULE.matcher(prompt);
        Matcher line = LINE.matcher(prompt);
        if (!file.find() || !rule.find() || !line.find()) {
            return new LlmReply("", 0, 0);
        }
        String source = file.group(1);
        int lineNumber = Integer.parseInt(line.group(1));

        String answer;
        if ("HARDCODED_SECRET".equals(rule.group(1))) {
            answer = fenced(fixSecret(source, lineNumber));
        } else {
            switch (sqlCalls++ % 3) {
                case 0 -> answer = fenced(constantQuery(source, lineNumber));
                case 1 -> answer = fenced(source);
                default -> answer = "Here is the fix: class Broken { void run( {";
            }
        }
        return new LlmReply(answer, 0, 0);
    }

    private static String fenced(String code) {
        return "```java\n" + code + "\n```";
    }

    private static String fixSecret(String source, int lineNumber) {
        CompilationUnit cu = FixScorer.parse(source);
        for (VariableDeclarator d : cu.findAll(VariableDeclarator.class)) {
            if (d.getBegin().map(p -> p.line).orElse(-1) == lineNumber && d.getInitializer().isPresent()) {
                String envName = d.getNameAsString().replaceAll("([a-z0-9])([A-Z])", "$1_$2").toUpperCase();
                d.setInitializer(new MethodCallExpr(new NameExpr("System"), "getenv",
                        new NodeList<>(new StringLiteralExpr(envName))));
            }
        }
        return cu.toString();
    }

    private static String constantQuery(String source, int lineNumber) {
        CompilationUnit cu = FixScorer.parse(source);
        for (MethodCallExpr call : cu.findAll(MethodCallExpr.class)) {
            if (call.getBegin().map(p -> p.line).orElse(-1) == lineNumber
                    && SQL_METHODS.contains(call.getNameAsString()) && !call.getArguments().isEmpty()) {
                call.setArgument(0, new StringLiteralExpr("SELECT 1"));
            }
        }
        return cu.toString();
    }
}
