package com.reviewer.eval;

import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.CallableDeclaration;
import com.github.javaparser.ast.body.EnumDeclaration;
import com.github.javaparser.ast.body.FieldDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.AssignExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.NameExpr;
import com.github.javaparser.ast.expr.ObjectCreationExpr;
import com.github.javaparser.ast.stmt.ForEachStmt;
import com.github.javaparser.ast.stmt.ReturnStmt;

import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * A second, more careful look at SQL calls, used only to double-check fixes.
 *
 * The scanner's SQL rule is quick: any StringBuilder, any += and any non-literal in a
 * concatenation counts as dynamic. That is fine for pointing at a line, but it also flags
 * good fixes, such as a query built from constant "AND col = ?" pieces. This check follows
 * the pieces instead. A SQL string is "dynamic" only if something that is not a constant can
 * reach it: a String parameter, a loop variable, a call it cannot see into. Numbers, booleans,
 * enum names, literals, final fields with constant values and locals that only ever hold
 * constants are treated as safe. When in doubt it says dynamic.
 */
final class StrictSqlCheck {

    private StrictSqlCheck() {}

    private static final Set<String> SAFE_TYPES = Set.of(
        "int", "long", "short", "byte", "boolean", "double", "float", "char",
        "Integer", "Long", "Short", "Byte", "Boolean", "Double", "Float");

    private static final Set<String> BUILDER_TYPES = Set.of("StringBuilder", "StringBuffer");

    /** String methods whose result is only as dynamic as what goes in. */
    private static final Set<String> PASS_THROUGH = Set.of(
        "append", "insert", "concat", "formatted", "toString", "trim", "strip",
        "toLowerCase", "toUpperCase", "intern");

    /** Number of SQL calls in the file whose query string is dynamic. */
    static int count(CompilationUnit cu) {
        int count = 0;
        for (MethodCallExpr call : cu.findAll(MethodCallExpr.class)) {
            if (!FixScorer.STRICT_SQL_SINKS.contains(call.getNameAsString())) continue;
            if (call.getArguments().isEmpty()) continue;
            if (dynamic(call.getArgument(0), enclosing(call), 0)) count++;
        }
        return count;
    }

    private static CallableDeclaration<?> enclosing(Node node) {
        Optional<CallableDeclaration> found = node.findAncestor(CallableDeclaration.class);
        return found.orElse(null);
    }

    static boolean dynamic(Expression e, CallableDeclaration<?> ctx, int depth) {
        if (depth > 8) return true;
        if (e.isLiteralExpr()) return false;
        if (e.isLambdaExpr() || e.isMethodReferenceExpr()) return false;   // not a string at all
        if (e.isEnclosedExpr()) return dynamic(e.asEnclosedExpr().getInner(), ctx, depth + 1);
        if (e.isCastExpr()) return dynamic(e.asCastExpr().getExpression(), ctx, depth + 1);
        if (e.isBinaryExpr()) {
            return dynamic(e.asBinaryExpr().getLeft(), ctx, depth + 1)
                    || dynamic(e.asBinaryExpr().getRight(), ctx, depth + 1);
        }
        if (e.isConditionalExpr()) {
            return dynamic(e.asConditionalExpr().getThenExpr(), ctx, depth + 1)
                    || dynamic(e.asConditionalExpr().getElseExpr(), ctx, depth + 1);
        }
        if (e.isNameExpr()) return dynamicName(e.asNameExpr().getNameAsString(), e, ctx, depth);
        if (e.isFieldAccessExpr() && e.asFieldAccessExpr().getScope().isThisExpr()) {
            return dynamicField(e.asFieldAccessExpr().getNameAsString(), e, depth);
        }
        if (e.isObjectCreationExpr()) {
            ObjectCreationExpr created = e.asObjectCreationExpr();
            if (!BUILDER_TYPES.contains(created.getTypeAsString())) return true;
            return anyDynamic(created.getArguments(), ctx, depth);
        }
        if (e.isMethodCallExpr()) return dynamicCall(e.asMethodCallExpr(), ctx, depth);
        return true;
    }

    private static boolean anyDynamic(List<Expression> expressions, CallableDeclaration<?> ctx, int depth) {
        for (Expression x : expressions) {
            if (dynamic(x, ctx, depth + 1)) return true;
        }
        return false;
    }

    private static boolean dynamicCall(MethodCallExpr call, CallableDeclaration<?> ctx, int depth) {
        String name = call.getNameAsString();
        Optional<Expression> scope = call.getScope();

        // String.format(...), String.join(...), String.valueOf(...), MessageFormat.format(...)
        if (scope.isPresent() && scope.get().isNameExpr()
                && Set.of("String", "MessageFormat").contains(scope.get().asNameExpr().getNameAsString())
                && Set.of("format", "join", "valueOf").contains(name)) {
            return anyDynamic(call.getArguments(), ctx, depth);
        }

        // direction.name() where direction is an enum declared in this file
        if (scope.isPresent() && scope.get().isNameExpr() && call.getArguments().isEmpty()
                && (name.equals("name") || name.equals("ordinal"))) {
            String type = declaredType(scope.get().asNameExpr().getNameAsString(), ctx);
            if (type != null && call.findCompilationUnit().map(cu -> cu.findAll(EnumDeclaration.class).stream()
                    .anyMatch(en -> en.getNameAsString().equals(type))).orElse(false)) {
                return false;
            }
        }

        if (scope.isPresent() && PASS_THROUGH.contains(name)) {
            return dynamic(scope.get(), ctx, depth + 1) || anyDynamic(call.getArguments(), ctx, depth);
        }

        // a method of this class: look at what it returns
        if (scope.isEmpty() || scope.get().isThisExpr()) {
            if (anyDynamic(call.getArguments(), ctx, depth)) return true;
            List<MethodDeclaration> targets = call.findCompilationUnit()
                    .map(cu -> cu.findAll(MethodDeclaration.class).stream()
                            .filter(m -> m.getNameAsString().equals(name)).toList())
                    .orElse(List.of());
            if (targets.isEmpty()) return true;
            for (MethodDeclaration target : targets) {
                List<ReturnStmt> returns = target.findAll(ReturnStmt.class);
                if (returns.isEmpty()) return true;
                for (ReturnStmt r : returns) {
                    if (r.getExpression().isEmpty() || dynamic(r.getExpression().get(), target, depth + 1)) return true;
                }
            }
            return false;
        }
        return true;
    }

    private static String declaredType(String name, CallableDeclaration<?> ctx) {
        if (ctx == null) return null;
        for (Parameter p : ctx.getParameters()) {
            if (p.getNameAsString().equals(name)) return p.getTypeAsString();
        }
        for (VariableDeclarator v : ctx.findAll(VariableDeclarator.class)) {
            if (v.getNameAsString().equals(name)) return v.getTypeAsString();
        }
        return null;
    }

    private static boolean dynamicName(String name, Expression at, CallableDeclaration<?> ctx, int depth) {
        if (ctx != null) {
            for (Parameter p : ctx.getParameters()) {
                if (p.getNameAsString().equals(name)) return !SAFE_TYPES.contains(p.getTypeAsString());
            }
            for (VariableDeclarator v : ctx.findAll(VariableDeclarator.class)) {
                if (!v.getNameAsString().equals(name)) continue;
                if (SAFE_TYPES.contains(v.getTypeAsString())) return false;
                if (v.findAncestor(ForEachStmt.class)
                        .map(f -> f.getVariable().getVariables().contains(v)).orElse(false)) {
                    return true;   // for (String value : values)
                }
                if (v.getInitializer().isPresent() && dynamic(v.getInitializer().get(), ctx, depth + 1)) return true;
                for (AssignExpr a : ctx.findAll(AssignExpr.class)) {
                    if (a.getTarget().toString().equals(name) && dynamic(a.getValue(), ctx, depth + 1)) return true;
                }
                if (BUILDER_TYPES.contains(v.getTypeAsString())) {
                    for (MethodCallExpr call : ctx.findAll(MethodCallExpr.class)) {
                        String method = call.getNameAsString();
                        if ((method.equals("append") || method.equals("insert")) && rootedAt(call, name)
                                && anyDynamic(call.getArguments(), ctx, depth)) {
                            return true;
                        }
                    }
                }
                return false;
            }
        }
        return dynamicField(name, at, depth);
    }

    /** True if the call chain starts at the variable: sql.append("a").append(b) is rooted at sql. */
    static boolean rootedAt(MethodCallExpr call, String variable) {
        Expression scope = call.getScope().orElse(null);
        while (scope != null && scope.isMethodCallExpr()) {
            scope = scope.asMethodCallExpr().getScope().orElse(null);
        }
        return scope != null && scope.isNameExpr() && scope.asNameExpr().getNameAsString().equals(variable);
    }

    /** A final field is as dynamic as the values it is given. Anything else is dynamic. */
    private static boolean dynamicField(String name, Expression at, int depth) {
        CompilationUnit cu = at.findCompilationUnit().orElse(null);
        if (cu == null) return true;
        for (FieldDeclaration field : cu.findAll(FieldDeclaration.class)) {
            for (VariableDeclarator v : field.getVariables()) {
                if (!v.getNameAsString().equals(name)) continue;
                if (!field.isFinal()) return true;
                if (SAFE_TYPES.contains(v.getTypeAsString())) return false;
                if (v.getInitializer().isPresent()) return dynamic(v.getInitializer().get(), null, depth + 1);
                // final and set in a constructor
                boolean assigned = false;
                for (AssignExpr a : cu.findAll(AssignExpr.class)) {
                    String target = a.getTarget().toString();
                    if (target.equals(name) || target.equals("this." + name)) {
                        assigned = true;
                        if (dynamic(a.getValue(), enclosing(a), depth + 1)) return true;
                    }
                }
                return !assigned;
            }
        }
        return true;
    }
}
