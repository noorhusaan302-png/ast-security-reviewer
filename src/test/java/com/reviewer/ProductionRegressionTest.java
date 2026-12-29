package com.reviewer;

import com.reviewer.engine.SourceParser;
import com.reviewer.model.Finding;
import com.reviewer.security.HmacVerifier;
import com.reviewer.visitors.SqlInjectionVisitor;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.junit.jupiter.api.Assertions.*;

class ProductionRegressionTest {
    private List<Finding> scan(String code) {
        var findings = new ArrayList<Finding>();
        SourceParser.parse(code).accept(new SqlInjectionVisitor(), findings);
        return findings;
    }

    @Test void propagatesServletSourceThroughLocalAssignmentToTypedJdbcSink() {
        var leads = scan("""
            class Sample {
                void run(jakarta.servlet.http.HttpServletRequest request, java.sql.Connection db) throws Exception {
                    String user = request.getParameter("user");
                    String query;
                    query = "SELECT * FROM users WHERE name = " + user;
                    db.prepareStatement(query);
                }
            }
            """);
        assertEquals(1, leads.size());
        assertEquals("CWE-89", leads.getFirst().cwe());
        assertEquals("HIGH", leads.getFirst().confidence());
        assertTrue(leads.getFirst().lineNumber() > 0, "findings must retain source locations");
    }

    @Test void constantAliasAndOverwrittenValueDoNotTriggerTypedSink() {
        assertTrue(scan("""
            class Sample {
                void run(jakarta.servlet.http.HttpServletRequest request, java.sql.Statement db) throws Exception {
                    String query = request.getParameter("user");
                    query = "SELECT " + "1";
                    String alias = query;
                    db.executeQuery(alias);
                }
            }
            """).isEmpty());
    }

    @Test void unsupportedControlFlowIsNotReportedAsProvenTaint() {
        assertEquals("LOW", scan("""
            class Sample {
                void run(jakarta.servlet.http.HttpServletRequest request, java.sql.Connection db, boolean enabled) throws Exception {
                    String query = request.getParameter("query");
                    if (enabled) query = "SELECT 1";
                    db.prepareStatement(query);
                }
            }
            """).getFirst().confidence());
    }

    @Test void parsesFlexibleConstructorBodyByDefault() {
        assertDoesNotThrow(() -> SourceParser.parse("""
            class Parent { Parent(int v) {} }
            class Child extends Parent {
                Child(int v) { int checked = v + 1; super(checked); }
            }
            """));
    }

    @Test void rejectsSymlinksMissingFilesAndOversize(@TempDir Path directory) throws IOException {
        var input = Files.writeString(directory.resolve("Valid.java"), "class Valid {}");
        var link = Files.createSymbolicLink(directory.resolve("Link.java"), input);
        assertThrows(IOException.class, () -> SourceParser.parse(link));
        assertThrows(IOException.class, () -> SourceParser.parse(directory.resolve("Missing.java")));
        var oversized = directory.resolve("Large.java");
        try (var channel = new java.io.RandomAccessFile(oversized.toFile(), "rw")) {
            channel.setLength(SourceParser.maxSourceBytes() + 1L);
        }
        assertThrows(IOException.class, () -> SourceParser.parse(oversized));
    }

    @Test void unconfiguredWebhookRejectsUnsignedPayload() {
        assertFalse(new HmacVerifier().isValidSignature("{}", null));
    }

    @Test void propagatesThroughSimpleLocalMethod() {
        var leads = scan("""
            class Sample {
                String wrap(String value) { return value; }
                void run(jakarta.servlet.http.HttpServletRequest req, java.sql.Connection db) throws Exception {
                    String input = req.getParameter("name");
                    db.prepareStatement("SELECT " + wrap(input));
                }
            }
            """);
        assertEquals(1, leads.size());
        assertEquals("HIGH", leads.getFirst().confidence());
    }

    @Test void localConstantMethodIsNotTreatedAsTainted() {
        assertTrue(scan("""
            class Sample {
                String constant(String value) { return "safe"; }
                void run(jakarta.servlet.http.HttpServletRequest req, java.sql.Connection db) throws Exception {
                    db.prepareStatement("SELECT " + constant(req.getParameter("name")));
                }
            }
            """).isEmpty());
    }

    @Test void localMethodDoesNotReadCallersShadowedLocals() {
        var leads = scan("""
            class Sample {
                String payload;
                String fromField() { return payload; }
                void run(jakarta.servlet.http.HttpServletRequest req, java.sql.Connection db) throws Exception {
                    String payload = req.getParameter("name");
                    db.prepareStatement("SELECT " + fromField());
                }
            }
            """);
        assertEquals(1, leads.size());
        assertNotEquals("HIGH", leads.getFirst().confidence());
    }

    @Test void assignmentThroughLocalHelperDoesNotModifyMapDuringUpdate() {
        var leads = scan("""
            class Sample {
                String wrap(String value) { return value; }
                void run(jakarta.servlet.http.HttpServletRequest req, java.sql.Connection db) throws Exception {
                    String query = "SELECT 1";
                    query = wrap(req.getParameter("query"));
                    db.prepareStatement(query);
                }
            }
            """);
        assertEquals(1, leads.size());
        assertEquals("HIGH", leads.getFirst().confidence());
    }

    @Test void helperPreservesRequestTypeForTaintSource() {
        var leads = scan("""
            class Sample {
                String read(jakarta.servlet.http.HttpServletRequest r) { return r.getParameter("id"); }
                void run(jakarta.servlet.http.HttpServletRequest req, java.sql.Connection db) throws Exception {
                    db.prepareStatement("SELECT " + read(req));
                }
            }
            """);
        assertEquals(1, leads.size());
        assertEquals("HIGH", leads.getFirst().confidence());
    }

    @Test void compoundAssignmentAndCastsPreserveTaint() {
        var leads = scan("""
            class Sample {
                void run(jakarta.servlet.http.HttpServletRequest req, java.sql.Connection db) throws Exception {
                    String query = "SELECT ";
                    query += (String) req.getParameter("id");
                    db.prepareStatement(query);
                }
            }
            """);
        assertEquals(1, leads.size());
        assertEquals("HIGH", leads.getFirst().confidence());
    }

    @Test void safeConstantCompoundAssignmentRemainsConstant() {
        assertTrue(scan("""
            class Sample {
                void run(java.sql.Connection db) throws Exception {
                    String query = "SELECT ";
                    query += "1";
                    db.prepareStatement(query);
                }
            }
            """).isEmpty());
    }

    @Test void typedJdbcTemplateDynamicQueryIsReviewedButBoundQueryIsNot() {
        var dynamic = scan("""
            class Sample {
                void run(jakarta.servlet.http.HttpServletRequest req, org.springframework.jdbc.core.JdbcTemplate db) {
                    db.queryForObject("SELECT * FROM users WHERE name = '" + req.getParameter("name") + "'", String.class);
                }
            }
            """);
        assertEquals(1, dynamic.size());
        assertEquals("HIGH", dynamic.getFirst().confidence());
        assertTrue(scan("""
            class Sample {
                void run(jakarta.servlet.http.HttpServletRequest req, org.springframework.jdbc.core.JdbcTemplate db) {
                    db.queryForObject("SELECT * FROM users WHERE name = ?", String.class, req.getParameter("name"));
                }
            }
            """).isEmpty());
    }

    @Test void unrelatedQueryForObjectMethodIsNotAssumedToBeSql() {
        assertTrue(scan("class Sample { void run(Other db, String value) { db.queryForObject(value); } }").isEmpty());
    }
}
