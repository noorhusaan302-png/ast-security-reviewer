package com.reviewer.eval;

import com.github.javaparser.ParserConfiguration;
import com.github.javaparser.StaticJavaParser;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.body.CallableDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.body.TypeDeclaration;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.AssignExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.NameExpr;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import com.github.javaparser.ast.stmt.ForEachStmt;
import com.reviewer.model.Finding;
import com.reviewer.visitors.HardcodedSecretVisitor;
import com.reviewer.visitors.SqlInjectionVisitor;

import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Decides whether a proposed fix is good, with no person in the loop.
 *
 * A fix passes when all three hold:
 *   1. the patched file still parses, and compiles with javac when a compiler is available
 *   2. scanning the patched file no longer reports the finding that was being fixed
 *   3. the scan reports nothing that was not there before
 *
 * The scanner can be dodged without fixing anything (rename the variable, move the
 * concatenation to a call it does not watch, delete the method, swap the query for a
 * constant, change what callers must pass). So a stricter result is recorded as well. It also needs:
 *   - every class and method of the original is still there
 *   - no method that other code can call changed its parameters, return type or thrown exceptions
 *   - for a SQL fix, the values that flowed into the query are still used by the method
 *   - a flagged secret value appears nowhere in the patched file
 *   - StrictSqlCheck finds one dynamic SQL call fewer than before (it also looks at
 *     prepareStatement, addBatch and similar calls, and it does not mind constant fragments)
 *
 * Passing means "our own scanner is satisfied and the code still builds". It is not a
 * proof that the code is secure or that it still behaves the same.
 */
public final class FixScorer {

    private FixScorer() {}

    /** The SQL rule's own methods plus other calls that take a SQL string. */
    static final Set<String> STRICT_SQL_SINKS = Set.of(
        "executeQuery", "executeUpdate", "execute", "executeLargeUpdate",
        "prepareStatement", "prepareCall", "addBatch", "createQuery", "createNativeQuery"
    );

    public record FixScore(
        boolean parses,
        Boolean compiles,          // null when javac was not run
        boolean targetGone,
        int newFindings,
        boolean structureKept,
        boolean signatureKept,
        boolean inputsKept,
        boolean secretRemoved,
        boolean strictSqlClean,
        boolean passed,
        boolean strictPassed,
        String failReason          // empty when the fix passed
    ) {}

    /** Runs the two rules on a source string, the same way the scanner does. */
    public static List<Finding> scan(String source) {
        return scan(parse(source));
    }

    static List<Finding> scan(CompilationUnit cu) {
        List<Finding> findings = new ArrayList<>();
        cu.accept(new SqlInjectionVisitor(), findings);
        cu.accept(new HardcodedSecretVisitor(), findings);
        return findings;
    }

    static CompilationUnit parse(String source) {
        StaticJavaParser.getParserConfiguration().setLanguageLevel(ParserConfiguration.LanguageLevel.BLEEDING_EDGE);
        return StaticJavaParser.parse(source);
    }

    public static boolean javacAvailable() {
        return ToolProvider.getSystemJavaCompiler() != null;
    }

    /**
     * @param fileName  the file's name, e.g. UserDao.java (javac needs it to match the public class)
     * @param original  the file as it was
     * @param target    the finding the fix was asked to remove
     * @param patched   the whole file as the model rewrote it
     * @param useJavac  also compile the patched file (skipped silently if no compiler is present)
     */
    public static FixScore score(String fileName, String original, Finding target, String patched, boolean useJavac) {
        CompilationUnit originalCu = parse(original);

        CompilationUnit patchedCu;
        try {
            if (patched == null || patched.isBlank()) throw new IllegalArgumentException("empty");
            patchedCu = parse(patched);
        } catch (Exception | StackOverflowError e) {
            return new FixScore(false, null, false, 0, false, false, false, false, false, false, false,
                    "patched file does not parse");
        }

        Boolean compiles = null;
        if (useJavac && javacAvailable()) {
            compiles = compiles(fileName, patched);
        }

        Map<String, Integer> before = countByRule(scan(originalCu));
        Map<String, Integer> after = countByRule(scan(patchedCu));

        String rule = target.ruleName();
        boolean targetGone = after.getOrDefault(rule, 0) < before.getOrDefault(rule, 0);
        int newFindings = 0;
        for (Map.Entry<String, Integer> e : after.entrySet()) {
            newFindings += Math.max(0, e.getValue() - before.getOrDefault(e.getKey(), 0));
        }

        boolean structureKept = structureKept(originalCu, patchedCu);
        boolean signatureKept = signatureKept(originalCu, patchedCu);
        boolean inputsKept = inputsKept(originalCu, target, patchedCu);
        boolean secretRemoved = secretRemoved(originalCu, target, patchedCu);
        boolean strictSqlClean = strictSqlClean(originalCu, patchedCu, rule);

        boolean passed = (compiles == null || compiles) && targetGone && newFindings == 0;
        boolean strictPassed = passed && structureKept && signatureKept && inputsKept && secretRemoved && strictSqlClean;

        String reason = "";
        if (compiles != null && !compiles) reason = "patched file does not compile";
        else if (!targetGone) reason = "the original finding is still reported";
        else if (newFindings > 0) reason = "the patch introduced " + newFindings + " new finding(s)";

        return new FixScore(true, compiles, targetGone, newFindings, structureKept, signatureKept, inputsKept,
                secretRemoved,
                strictSqlClean, passed, strictPassed, reason);
    }

    private static Map<String, Integer> countByRule(List<Finding> findings) {
        Map<String, Integer> counts = new HashMap<>();
        for (Finding f : findings) counts.merge(f.ruleName(), 1, Integer::sum);
        return counts;
    }

    /** Every class and method name of the original must still exist. Adding new ones is fine. */
    private static boolean structureKept(CompilationUnit original, CompilationUnit patched) {
        Set<String> typesAfter = new HashSet<>();
        for (TypeDeclaration<?> t : patched.findAll(TypeDeclaration.class)) typesAfter.add(t.getNameAsString());
        for (TypeDeclaration<?> t : original.findAll(TypeDeclaration.class)) {
            if (!typesAfter.contains(t.getNameAsString())) return false;
        }
        Set<String> methodsAfter = new HashSet<>();
        for (MethodDeclaration m : patched.findAll(MethodDeclaration.class)) methodsAfter.add(m.getNameAsString());
        for (MethodDeclaration m : original.findAll(MethodDeclaration.class)) {
            if (!methodsAfter.contains(m.getNameAsString())) return false;
        }
        return true;
    }

    /**
     * Every method and constructor that is not private must still be there with the same parameter
     * types, return type and static-ness, and must not throw anything new. Otherwise code that
     * calls it would stop compiling, which a single-file compile cannot notice.
     */
    static boolean signatureKept(CompilationUnit original, CompilationUnit patched) {
        Set<String> after = new HashSet<>();
        Map<String, Set<String>> thrownAfter = new HashMap<>();
        for (CallableDeclaration<?> c : patched.findAll(CallableDeclaration.class)) {
            if (c.isPrivate()) continue;
            after.add(signature(c));
            thrownAfter.put(signature(c), thrown(c));
        }
        for (CallableDeclaration<?> c : original.findAll(CallableDeclaration.class)) {
            if (c.isPrivate()) continue;
            String sig = signature(c);
            if (!after.contains(sig)) return false;
            if (!thrown(c).containsAll(thrownAfter.get(sig))) return false;
        }
        return true;
    }

    private static String signature(CallableDeclaration<?> c) {
        StringBuilder sig = new StringBuilder();
        if (c.isStatic()) sig.append("static ");
        if (c instanceof MethodDeclaration m) sig.append(m.getTypeAsString().replaceAll("\\s+", "")).append(' ');
        sig.append(c.getNameAsString()).append('(');
        for (Parameter p : c.getParameters()) {
            sig.append(p.getTypeAsString().replaceAll("\\s+", "")).append(p.isVarArgs() ? "..." : "").append(',');
        }
        return sig.append(')').toString();
    }

    private static Set<String> thrown(CallableDeclaration<?> c) {
        Set<String> names = new HashSet<>();
        c.getThrownExceptions().forEach(t -> names.add(t.asString().replaceAll("^.*\\.", "")));
        return names;
    }

    /**
     * For a SQL fix in a method other code can call: the parameters whose values flowed into the
     * query must still be used by that method. Catches "fixes" that drop the user's input, for
     * example by running a constant query. Parameters that only carry the connection are left to
     * the signature check.
     */
    private static boolean inputsKept(CompilationUnit original, Finding target, CompilationUnit patched) {
        if (!"SQL_INJECTION_RISK".equals(target.ruleName())) return true;
        for (MethodCallExpr call : original.findAll(MethodCallExpr.class)) {
            if (call.getBegin().map(p -> p.line).orElse(-1) != target.lineNumber()) continue;
            if (!call.toString().equals(target.codeSnippet()) || call.getArguments().isEmpty()) continue;
            MethodDeclaration method = call.findAncestor(MethodDeclaration.class).orElse(null);
            if (method == null || method.isPrivate()) return true;

            Set<String> flowing = namesFlowingInto(call.getArgument(0), method);
            Set<String> usedAfter = new HashSet<>();
            for (MethodDeclaration m : patched.findAll(MethodDeclaration.class)) {
                if (m.getNameAsString().equals(method.getNameAsString())) usedAfter.addAll(namesUsed(m));
            }
            for (Parameter parameter : method.getParameters()) {
                String name = parameter.getNameAsString();
                if (flowing.contains(name) && !usedAfter.contains(name)) return false;
            }
        }
        return true;
    }

    /** Names the expression is built from, followed back through locals, += and builder appends. */
    private static Set<String> namesFlowingInto(Expression start, MethodDeclaration method) {
        Set<String> seen = new HashSet<>();
        List<String> todo = new ArrayList<>();
        addNames(start, seen, todo);
        while (!todo.isEmpty()) {
            String name = todo.remove(todo.size() - 1);
            for (VariableDeclarator v : method.findAll(VariableDeclarator.class)) {
                if (!v.getNameAsString().equals(name)) continue;
                v.getInitializer().ifPresent(init -> addNames(init, seen, todo));
                v.findAncestor(ForEachStmt.class).ifPresent(loop -> {
                    if (loop.getVariable().getVariables().contains(v)) addNames(loop.getIterable(), seen, todo);
                });
            }
            for (AssignExpr a : method.findAll(AssignExpr.class)) {
                if (a.getTarget().toString().equals(name)) addNames(a.getValue(), seen, todo);
            }
            for (MethodCallExpr c : method.findAll(MethodCallExpr.class)) {
                if ((c.getNameAsString().equals("append") || c.getNameAsString().equals("insert"))
                        && StrictSqlCheck.rootedAt(c, name)) {
                    c.getArguments().forEach(arg -> addNames(arg, seen, todo));
                }
            }
        }
        return seen;
    }

    private static void addNames(Expression e, Set<String> seen, List<String> todo) {
        List<NameExpr> names = new ArrayList<>(e.findAll(NameExpr.class));
        for (NameExpr n : names) {
            if (seen.add(n.getNameAsString())) todo.add(n.getNameAsString());
        }
    }

    private static Set<String> namesUsed(MethodDeclaration method) {
        Set<String> names = new HashSet<>();
        for (NameExpr name : method.findAll(NameExpr.class)) names.add(name.getNameAsString());
        return names;
    }

    /** For a hardcoded secret: the flagged value must not appear as a string anywhere in the patched file. */
    private static boolean secretRemoved(CompilationUnit original, Finding target, CompilationUnit patched) {
        if (!"HARDCODED_SECRET".equals(target.ruleName())) return true;
        Set<String> secrets = new HashSet<>();
        for (VariableDeclarator d : original.findAll(VariableDeclarator.class)) {
            int line = d.getBegin().map(p -> p.line).orElse(-1);
            if (line == target.lineNumber() && d.getInitializer().isPresent()
                    && d.getInitializer().get() instanceof StringLiteralExpr literal) {
                secrets.add(literal.getValue());
            }
        }
        for (StringLiteralExpr literal : patched.findAll(StringLiteralExpr.class)) {
            if (secrets.contains(literal.getValue())) return false;
        }
        return true;
    }

    /** A SQL fix must leave one dynamic SQL call fewer than before. Any other fix must not add one. */
    private static boolean strictSqlClean(CompilationUnit original, CompilationUnit patched, String rule) {
        int before = StrictSqlCheck.count(original);
        int after = StrictSqlCheck.count(patched);
        if ("SQL_INJECTION_RISK".equals(rule)) return after <= Math.max(0, before - 1);
        return after <= before;
    }

    /** Compiles one file with javac against the JDK only. Warnings are ignored. */
    static boolean compiles(String fileName, String source) {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        Path dir = null;
        try {
            dir = Files.createTempDirectory("fix-compile");
            Path file = dir.resolve(fileName);
            Files.writeString(file, source);
            DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
            try (StandardJavaFileManager files = compiler.getStandardFileManager(diagnostics, null, null)) {
                List<String> options = List.of("-proc:none", "-nowarn", "-d", dir.resolve("out").toString());
                compiler.getTask(null, files, diagnostics, options, null, files.getJavaFileObjects(file.toFile()))
                        .call();
            }
            return diagnostics.getDiagnostics().stream().noneMatch(d -> d.getKind() == Diagnostic.Kind.ERROR);
        } catch (IOException e) {
            return false;
        } finally {
            deleteQuietly(dir);
        }
    }

    private static void deleteQuietly(Path dir) {
        if (dir == null) return;
        try (Stream<Path> walk = Files.walk(dir)) {
            walk.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        } catch (IOException ignored) {
            // a leftover temp folder is harmless
        }
    }
}
