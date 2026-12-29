package com.reviewer.engine;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.junit.jupiter.api.Assertions.*;

class ProjectIndexTest {
    @Test void resolvesCrossFileTypesAndMethods(@TempDir Path root) throws Exception {
        Files.writeString(root.resolve("Target.java"), "package example; public class Target { public String apply(String x) { return x; } }");
        var context = SourceParser.parse("package caller; import example.Target; class Caller {} ");
        var index = new ProjectIndex(10);
        index.index(root);
        assertEquals(1, index.indexedTypes());
        assertTrue(index.resolveType(context, "Target").isPresent());
        assertTrue(index.resolveMethod(context, "Target", "apply", 1).isPresent());
        assertTrue(index.resolveMethod(context, "Target", "apply", 2).isEmpty());
        assertTrue(index.resolveType(context, "Missing").isEmpty());
    }

    @Test void rejectsAmbiguousDeclarationsAndOverloads(@TempDir Path root) throws Exception {
        Files.writeString(root.resolve("One.java"), "package example; class Thing { void run(String a) {} void run(int a) {} }");
        Files.writeString(root.resolve("Two.java"), "package other; class Thing {} ");
        var index = new ProjectIndex(10); index.index(root);
        assertTrue(index.resolveType(SourceParser.parse("import example.*; import other.*; class C {}"), "Thing").isEmpty());
        assertTrue(index.resolveMethod(SourceParser.parse("import example.Thing; class C {}"), "Thing", "run", 1).isEmpty());
    }

    @Test void reportsBadFilesAndEnforcesFileLimit(@TempDir Path root) throws Exception {
        Files.writeString(root.resolve("Broken.java"), "class {");
        Files.writeString(root.resolve("Good.java"), "class Good {}");
        var index = new ProjectIndex(2); index.index(root);
        assertEquals(1, index.indexedTypes());
        assertEquals(1, index.diagnostics().size());
        assertThrows(IOException.class, () -> new ProjectIndex(1).index(root));
        assertThrows(IOException.class, () -> new ProjectIndex(2, 1).index(root));
    }

    @Test void projectScanFindsSqlThroughCrossFileStaticField(@TempDir Path root) throws Exception {
        Files.writeString(root.resolve("Helper.java"), "package example; public class Helper { public static org.springframework.jdbc.core.JdbcTemplate db; }");
        Files.writeString(root.resolve("Caller.java"), "package example; class Caller { void run(String sql) { Helper.db.queryForObject(sql, String.class); } }");
        var index = new ProjectIndex(10); index.index(root);
        var findings = new java.util.ArrayList<com.reviewer.model.Finding>();
        index.units().entrySet().stream().filter(e -> e.getKey().endsWith("Caller.java"))
            .findFirst().orElseThrow().getValue().accept(new com.reviewer.visitors.SqlInjectionVisitor(index), findings);
        assertEquals(1, findings.size());
        assertEquals("CWE-89", findings.getFirst().cwe());
    }

    @Test void projectScanTracksTaintThroughCrossFileStaticReturn(@TempDir Path root) throws Exception {
        Files.writeString(root.resolve("Helper.java"), "package example; class Helper { static String wrap(String value) { return value; } }");
        Files.writeString(root.resolve("Caller.java"), "package example; class Caller { void run(jakarta.servlet.http.HttpServletRequest req, java.sql.Connection db) throws Exception { db.prepareStatement(\"SELECT \" + Helper.wrap(req.getParameter(\"id\"))); } }");
        var index = new ProjectIndex(10); index.index(root);
        var findings = new java.util.ArrayList<com.reviewer.model.Finding>();
        index.units().entrySet().stream().filter(e -> e.getKey().endsWith("Caller.java"))
            .findFirst().orElseThrow().getValue().accept(new com.reviewer.visitors.SqlInjectionVisitor(index), findings);
        assertEquals(1, findings.size());
        assertEquals("HIGH", findings.getFirst().confidence());
    }

    @Test void exactConstructedInstanceCanReturnConstantWithoutFalseLead(@TempDir Path root) throws Exception {
        Files.writeString(root.resolve("Helper.java"), "package example; class Helper { String value(String x) { return \"fixed\"; } }");
        Files.writeString(root.resolve("Caller.java"), "package example; class Caller { void run(String input, java.sql.Connection db) throws Exception { Helper h = new Helper(); db.prepareStatement(\"SELECT \" + h.value(input)); } }");
        var index = new ProjectIndex(10); index.index(root);
        var findings = new java.util.ArrayList<com.reviewer.model.Finding>();
        index.units().entrySet().stream().filter(e -> e.getKey().endsWith("Caller.java"))
            .findFirst().orElseThrow().getValue().accept(new com.reviewer.visitors.SqlInjectionVisitor(index), findings);
        assertTrue(findings.isEmpty());
    }

    @Test void reassignedInstanceRemainsUnresolved(@TempDir Path root) throws Exception {
        Files.writeString(root.resolve("Helper.java"), "package example; class Helper { String value(String x) { return \"fixed\"; } }");
        Files.writeString(root.resolve("Caller.java"), "package example; class Caller { void run(Helper other, String input, java.sql.Connection db) throws Exception { Helper h = new Helper(); h = other; db.prepareStatement(\"SELECT \" + h.value(input)); } }");
        var index = new ProjectIndex(10); index.index(root);
        var findings = new java.util.ArrayList<com.reviewer.model.Finding>();
        index.units().entrySet().stream().filter(e -> e.getKey().endsWith("Caller.java"))
            .findFirst().orElseThrow().getValue().accept(new com.reviewer.visitors.SqlInjectionVisitor(index), findings);
        assertEquals(1, findings.size());
    }

    @Test void reassignmentInsideAnotherInitializerInvalidatesExactType(@TempDir Path root) throws Exception {
        Files.writeString(root.resolve("Helper.java"), "package example; class Helper { String value(String x) { return \"fixed\"; } }");
        Files.writeString(root.resolve("Caller.java"), "package example; class Caller { void run(Helper other, String input, java.sql.Connection db) throws Exception { Helper h = new Helper(); Helper alias = (h = other); db.prepareStatement(\"SELECT \" + h.value(input)); } }");
        var index = new ProjectIndex(10); index.index(root);
        var findings = new java.util.ArrayList<com.reviewer.model.Finding>();
        index.units().entrySet().stream().filter(e -> e.getKey().endsWith("Caller.java"))
            .findFirst().orElseThrow().getValue().accept(new com.reviewer.visitors.SqlInjectionVisitor(index), findings);
        assertEquals(1, findings.size());
    }

    @Test void localVariableShadowingATypeDoesNotResolveItsStaticField(@TempDir Path root) throws Exception {
        Files.writeString(root.resolve("Helper.java"), "package example; class Helper { static org.springframework.jdbc.core.JdbcTemplate db; }");
        Files.writeString(root.resolve("Caller.java"), "package example; class Caller { void run(Other Helper, String value) { Helper.db.queryForObject(value); } } class Other { Other db; void queryForObject(String s) {} }");
        var index = new ProjectIndex(10); index.index(root);
        var findings = new java.util.ArrayList<com.reviewer.model.Finding>();
        index.units().entrySet().stream().filter(e -> e.getKey().endsWith("Caller.java"))
            .findFirst().orElseThrow().getValue().accept(new com.reviewer.visitors.SqlInjectionVisitor(index), findings);
        assertTrue(findings.isEmpty());
    }

    @Test void recursiveCrossFileHelperTerminatesConservatively(@TempDir Path root) throws Exception {
        Files.writeString(root.resolve("Helper.java"), "package example; class Helper { static String loop(String x) { return Helper.loop(x); } }");
        Files.writeString(root.resolve("Caller.java"), "package example; class Caller { void run(jakarta.servlet.http.HttpServletRequest r, java.sql.Connection db) throws Exception { db.prepareStatement(Helper.loop(r.getParameter(\"id\"))); } }");
        var index = new ProjectIndex(10); index.index(root);
        var findings = new java.util.ArrayList<com.reviewer.model.Finding>();
        index.units().entrySet().stream().filter(e -> e.getKey().endsWith("Caller.java"))
            .findFirst().orElseThrow().getValue().accept(new com.reviewer.visitors.SqlInjectionVisitor(index), findings);
        assertEquals(1, findings.size());
        assertEquals("LOW", findings.getFirst().confidence());
    }

    @Test void buildsBoundedInterfaceCallEdges(@TempDir Path root) throws Exception {
        Files.writeString(root.resolve("Handler.java"), "package example; interface Handler { void apply(); }");
        Files.writeString(root.resolve("First.java"), "package example; class First implements Handler { public void apply() {} }");
        Files.writeString(root.resolve("Second.java"), "package example; class Second implements Handler { public void apply() {} }");
        Files.writeString(root.resolve("Caller.java"), "package example; class Caller { void run(Handler h) { h.apply(); } }");
        var index = new ProjectIndex(10); index.index(root);
        var graph = ProjectCallGraph.build(index, 10);
        assertEquals(2, graph.edges().size());
        assertEquals(0, graph.unresolvedCalls());
        assertThrows(IllegalArgumentException.class, () -> ProjectCallGraph.build(index, 0));
    }

    @Test void indexesPathsAndKeepsOnlyBoundedRecentTrees(@TempDir Path root) throws Exception {
        for (int i = 0; i < 20; i++) Files.writeString(root.resolve("T" + i + ".java"), "package example; class T" + i + " {}");
        var index = new ProjectIndex(20); index.index(root);
        assertEquals(0, index.residentUnits());
        for (var ignored : index.units().entrySet()) assertTrue(index.residentUnits() <= 8);
        assertTrue(index.resolveType(SourceParser.parse("package example; class C {}"), "T0").isPresent());
        assertTrue(index.residentUnits() <= 8);
    }

    @Test void changedIndexedSourceCannotReuseStaleCachedTree(@TempDir Path root) throws Exception {
        Path source = Files.writeString(root.resolve("T.java"), "package example; class T {}");
        var index = new ProjectIndex(2); index.index(root);
        var context = SourceParser.parse("package example; class C {}");
        assertTrue(index.resolveType(context, "T").isPresent());
        Files.writeString(source, "package example; class T { int changed; }");
        assertTrue(index.resolveType(context, "T").isEmpty());
        assertTrue(index.diagnostics().stream().anyMatch(d -> d.message().contains("Resolution failed")));
        assertThrows(java.io.UncheckedIOException.class, () -> index.units().values().iterator().next());
    }

    @Test void resolvesDirectInterfaceImplementationsWithoutGuessingOverloads(@TempDir Path root) throws Exception {
        Files.writeString(root.resolve("Handler.java"), "package example; interface Handler { String apply(String x); }");
        Files.writeString(root.resolve("First.java"), "package example; class First implements Handler { public String apply(String x) { return x; } }");
        Files.writeString(root.resolve("Second.java"), "package example; class Second implements Handler { public String apply(String x) { return x; } }");
        var index = new ProjectIndex(10); index.index(root);
        var context = SourceParser.parse("package example; class Caller {} ");
        assertEquals(2, index.resolveInterfaceTargets(context, "Handler", "apply", 1).size());
        assertTrue(index.resolveInterfaceTargets(context, "Handler", "apply", 2).isEmpty());
    }

    @Test void propagatesPossibleTaintThroughIndexedInterfaceReturn(@TempDir Path root) throws Exception {
        Files.writeString(root.resolve("Handler.java"), "package example; interface Handler { String apply(String x); }");
        Files.writeString(root.resolve("First.java"), "package example; class First implements Handler { public String apply(String x) { return x; } }");
        Files.writeString(root.resolve("Second.java"), "package example; class Second implements Handler { public String apply(String x) { return \"fixed\"; } }");
        Files.writeString(root.resolve("Caller.java"), "package example; class Caller { void run(Handler h, jakarta.servlet.http.HttpServletRequest r, java.sql.Connection db) throws Exception { db.prepareStatement(\"SELECT \" + h.apply(r.getParameter(\"id\"))); } }");
        var index = new ProjectIndex(10); index.index(root);
        var findings = new java.util.ArrayList<com.reviewer.model.Finding>();
        index.units().entrySet().stream().filter(e -> e.getKey().endsWith("Caller.java"))
            .findFirst().orElseThrow().getValue().accept(new com.reviewer.visitors.SqlInjectionVisitor(index), findings);
        assertEquals(1, findings.size());
        assertEquals("HIGH", findings.getFirst().confidence());
    }

    @Test void unverifiedSanitizerNameDoesNotSuppressSqlLead(@TempDir Path root) throws Exception {
        Files.writeString(root.resolve("Caller.java"), "package example; class Caller { void run(String input, java.sql.Connection db) throws Exception { db.prepareStatement(\"SELECT \" + Cleaner.sanitize(input)); } } ");
        var index = new ProjectIndex(10); index.index(root);
        var findings = new java.util.ArrayList<com.reviewer.model.Finding>();
        index.units().values().iterator().next().accept(new com.reviewer.visitors.SqlInjectionVisitor(index), findings);
        assertEquals(1, findings.size());
    }
}
