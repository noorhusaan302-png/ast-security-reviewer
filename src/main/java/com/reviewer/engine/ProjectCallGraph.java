package com.reviewer.engine;

import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.expr.MethodCallExpr;
import java.util.ArrayList;
import java.util.List;

/** Bounded partial graph for direct calls and directly implemented interfaces. */
public final class ProjectCallGraph {
    public record Edge(MethodDeclaration caller, MethodDeclaration target) {}
    public record Graph(List<Edge> edges, int unresolvedCalls) {}
    private ProjectCallGraph() {}

    /** The same bounded target resolution can be used by a taint consumer. */
    public static List<MethodDeclaration> targets(ProjectIndex index, com.github.javaparser.ast.CompilationUnit unit,
                                                   String type, String method, int arity) {
        var declaration = index.resolveType(unit, type);
        if (declaration.isEmpty()) return List.of();
        return declaration.get().isInterface()
            ? index.resolveInterfaceTargets(unit, type, method, arity)
            : index.resolveMethod(unit, type, method, arity).stream().toList();
    }

    public static Graph build(ProjectIndex index, int maxCalls) {
        if (maxCalls < 1 || maxCalls > 1_000_000) throw new IllegalArgumentException("Invalid call limit");
        var edges = new ArrayList<Edge>();
        int unresolved = 0, examined = 0;
        for (var unit : index.units().values()) {
            for (var caller : unit.findAll(MethodDeclaration.class)) {
                for (var call : caller.findAll(MethodCallExpr.class)) {
                    if (call.findAncestor(MethodDeclaration.class).orElse(null) != caller) continue;
                    if (++examined > maxCalls) throw new IllegalStateException("Project exceeds configured call limit");
                    if (call.getScope().isEmpty() || !call.getScope().get().isNameExpr()) { unresolved++; continue; }
                    String scope = call.getScope().get().asNameExpr().getNameAsString();
                    var parameter = caller.getParameters().stream().filter(p -> p.getNameAsString().equals(scope)).findFirst();
                    if (parameter.isEmpty() && caller.findAll(com.github.javaparser.ast.body.VariableDeclarator.class)
                        .stream().anyMatch(v -> v.getNameAsString().equals(scope))) { unresolved++; continue; }
                    String type = parameter.map(p -> p.getTypeAsString()).orElse(scope);
                    var targets = targets(index, unit, type, call.getNameAsString(), call.getArguments().size());
                    if (targets.isEmpty()) unresolved++;
                    else for (var target : targets) {
                        if (edges.size() >= maxCalls) throw new IllegalStateException("Project exceeds configured edge limit");
                        edges.add(new Edge(caller, target));
                    }
                }
            }
        }
        return new Graph(List.copyOf(edges), unresolved);
    }
}
