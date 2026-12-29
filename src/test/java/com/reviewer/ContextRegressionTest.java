package com.reviewer;

import com.reviewer.engine.SourceParser;
import com.reviewer.model.Finding;
import com.reviewer.visitors.HardcodedSecretVisitor;
import com.reviewer.visitors.SqlInjectionVisitor;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class ContextRegressionTest {
    private List<Finding> scan(String source) {
        var unit = SourceParser.parse(source);
        var results = new ArrayList<Finding>();
        unit.accept(new SqlInjectionVisitor(), results);
        unit.accept(new HardcodedSecretVisitor(), results);
        return results;
    }

    @Test void parsesJava22UnnamedLambdaParameter() {
        assertDoesNotThrow(() -> SourceParser.parse(
            "class Demo { java.util.function.Consumer<String> c = _ -> {}; }"));
    }

    @Test void jdbcConcatenationRemainsVisible() {
        assertEquals("SQL_INJECTION_RISK", scan("""
            class Demo {
                void load(java.sql.Statement stmt, String name) throws Exception {
                    stmt.execute("SELECT * FROM users WHERE name = " + name);
                }
            }
            """).getFirst().ruleName());
    }

    @Test void parameterizedQueryAndExecutorAreClean() {
        assertTrue(scan("""
            class Demo {
                void load(java.sql.Connection db, String name, Worker worker) throws Exception {
                    try (var stmt = db.prepareStatement("SELECT * FROM users WHERE name = ?")) {
                        stmt.setString(1, name);
                        stmt.execute();
                    }
                    worker.execute("Load " + name);
                }
            }
            """).isEmpty());
    }

    @Test void metadataDoesNotHideRealApiKey() {
        var findings = scan("""
            class Config {
                String PASSWORD_KEY = "password";
                String defaultToken = "<token>";
                String api_key = "synthetic-credential-value";
            }
            """);
        assertEquals(1, findings.size());
        assertTrue(findings.getFirst().message().contains("api_key"));
        assertFalse(findings.getFirst().codeSnippet().contains("synthetic-credential-value"));
    }
}
