package com.reviewer.visitors;

import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.visitor.VoidVisitorAdapter;
import com.reviewer.analysis.SqlFlowAnalyzer;
import com.reviewer.engine.ProjectIndex;
import com.reviewer.model.Finding;

import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/** Reports SQL sinks in a compilation unit that receive dynamic or untrusted text. */
public class SqlInjectionVisitor extends VoidVisitorAdapter<List<Finding>> {
    private final ProjectIndex project;

    private final Set<String> incomplete = new TreeSet<>();

    public SqlInjectionVisitor() { this(null); }
    public SqlInjectionVisitor(ProjectIndex project) { this.project = project; }

    @Override
    public void visit(CompilationUnit unit, List<Finding> findings) {
        var analyzer = new SqlFlowAnalyzer(unit, project);
        findings.addAll(analyzer.analyze());
        incomplete.addAll(analyzer.incomplete());
    }

    /** Reasons any analyzed unit received only partial analysis; empty when coverage was complete. */
    public Set<String> incomplete() { return Set.copyOf(incomplete); }
}
