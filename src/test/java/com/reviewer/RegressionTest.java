package com.reviewer;

import com.reviewer.engine.SourceParser;
import com.reviewer.visitors.HardcodedSecretVisitor;
import com.reviewer.visitors.FlowSqlVisitor;
import com.reviewer.model.Finding;
import org.junit.jupiter.api.Test;
import java.util.ArrayList;
import static org.junit.jupiter.api.Assertions.*;

class RegressionTest {
    @Test void parsesModernJava() {
        assertNotNull(SourceParser.parse("record Person(String name) {}"));
    }
    @Test void preprocessesRepeatedUnicodeEscape() {
        String source = "class T { String text = \"" + "\\" + "uu00F1\"; }";
        assertNotNull(SourceParser.parse(source));
    }
    @Test void reportsInvalidSourceWithDiagnostics() {
        var ex = assertThrows(RuntimeException.class, () -> SourceParser.parse("class {"));
        assertFalse(ex.getMessage().isBlank());
    }
    @Test void credentialEvidenceIsRedacted() {
        var findings = new ArrayList<Finding>();
        new HardcodedSecretVisitor().visit(SourceParser.parse("class T { String password = \"secret-value\"; }"), findings);
        assertEquals(1, findings.size());
        assertFalse(findings.get(0).codeSnippet().contains("secret-value"));
        assertNotEquals("CRITICAL", findings.get(0).severity());
    }
    @Test void constantSqlConcatenationIsIgnored() {
        var findings = new ArrayList<Finding>();
        new FlowSqlVisitor().visit(SourceParser.parse("class T { void f() { db.execute(\"SELECT \" + \"1\"); } }"), findings);
        assertTrue(findings.isEmpty());
    }
    @Test void dynamicSqlRemainsAReviewLead() {
        var findings = new ArrayList<Finding>();
        new FlowSqlVisitor().visit(SourceParser.parse("class T { void f(String x) { db.executeQuery(\"SELECT \" + x); } }"), findings);
        assertEquals(1, findings.size());
        assertNotEquals("CRITICAL", findings.get(0).severity());
    }
    @Test void credentialRemediationDoesNotSendSourceToModel() {
        var calls = new ArrayList<String>();
        var client = new com.reviewer.engine.LlmClient() {
            public String provider() { return "recording"; }
            public String model() { return "recording"; }
            public com.reviewer.engine.LlmReply complete(String prompt) {
                calls.add(prompt);
                return new com.reviewer.engine.LlmReply("int x = 1;", 0, 0);
            }
        };
        var results = new com.reviewer.service.ReviewService(client)
                .reviewSourceCode("class T { String password = \"secret-value\"; }");
        assertEquals(1, results.size());
        assertTrue(calls.isEmpty());
    }
    @Test void reviewReturnsGuidanceWithoutCallingModel() {
        var results = new com.reviewer.service.ReviewService().reviewSourceCode("class T { String password = \"secret-value\"; }");
        assertEquals(1, results.size());
        assertFalse(results.get(0).isValid());
        assertFalse(results.get(0).suggestedFix().contains("secret-value"));
    }
    @Test void emptyModelOutputIsNotAValidFix() {
        assertFalse(com.reviewer.engine.FixValidator.isValidJavaSnippet("  "));
    }
}
