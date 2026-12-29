package com.reviewer;

import com.github.javaparser.StaticJavaParser;
import com.reviewer.engine.FixValidator;
import com.reviewer.model.Finding;
import com.reviewer.security.HmacVerifier;
import com.reviewer.visitors.HardcodedSecretVisitor;
import com.reviewer.visitors.SqlInjectionVisitor;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class AstSecurityReviewerTest {
    private List<Finding> sqlFindings(String source) {
        List<Finding> findings = new ArrayList<>();
        new SqlInjectionVisitor().visit(StaticJavaParser.parse(source), findings);
        return findings;
    }

    private List<Finding> secretFindings(String source) {
        List<Finding> findings = new ArrayList<>();
        new HardcodedSecretVisitor().visit(StaticJavaParser.parse(source), findings);
        return findings;
    }

    @Test void sqlConcatenationIsReported() {
        var findings = sqlFindings("class T { void f(String id) { db.executeQuery(\"select * from t where id=\" + id); } }");
        assertEquals(1, findings.size());
        assertEquals("SQL_INJECTION_RISK", findings.get(0).ruleName());
        assertEquals(1, findings.get(0).lineNumber());
    }

    @Test void constantSqlIsNotReported() {
        assertTrue(sqlFindings("class T { void f() { db.executeQuery(\"select * from t\"); } }").isEmpty());
    }

    @Test void preparedStatementWithoutConcatenationIsNotReported() {
        assertTrue(sqlFindings("class T { void f() { db.executeQuery(query); } }").isEmpty());
    }

    @Test void multipleConcatenationsAreReported() {
        assertEquals(2, sqlFindings("class T { void f(String x) { db.execute(\"SELECT \" + x); db.executeUpdate(\"b\" + x); } }").size());
    }

    @Test void passwordLiteralIsReported() {
        var findings = secretFindings("class T { String password = \"example\"; }");
        assertEquals(1, findings.size());
        assertEquals("HARDCODED_SECRET", findings.get(0).ruleName());
    }

    @Test void environmentVariableIsNotReported() {
        assertTrue(secretFindings("class T { String password = System.getenv(\"PASSWORD\"); }").isEmpty());
    }

    @Test void ordinaryConstantIsNotReported() {
        assertTrue(secretFindings("class T { String greeting = \"hello\"; }").isEmpty());
    }

    @Test void codeFenceIsRemoved() {
        assertEquals("int x = 1;", FixValidator.cleanCode("```java\nint x = 1;\n```"));
    }

    @Test void validStatementIsAccepted() {
        assertTrue(FixValidator.isValidJavaSnippet("int x = 1;"));
    }

    @Test void invalidStatementIsRejected() {
        assertFalse(FixValidator.isValidJavaSnippet("int x = ;"));
    }

    private HmacVerifier verifier() throws ReflectiveOperationException {
        var verifier = new HmacVerifier();
        var secret = HmacVerifier.class.getDeclaredField("webhookSecret");
        secret.setAccessible(true);
        secret.set(verifier, "key");
        return verifier;
    }

    @Test void validWebhookSignatureIsAccepted() throws Exception {
        assertTrue(verifier().isValidSignature("The quick brown fox jumps over the lazy dog",
            "sha256=f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"));
    }

    @Test void alteredPayloadIsRejected() throws Exception {
        assertFalse(verifier().isValidSignature("changed",
            "sha256=f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"));
    }

    @Test void missingWebhookSignatureIsRejected() throws Exception {
        assertFalse(verifier().isValidSignature("payload", null));
    }
}
