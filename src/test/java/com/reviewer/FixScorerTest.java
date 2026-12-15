package com.reviewer;

import com.reviewer.eval.FixScorer;
import com.reviewer.eval.FixScorer.FixScore;
import com.reviewer.model.Finding;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** The automatic pass/fail check for a proposed fix. */
public class FixScorerTest {

    private static final String SQL_VULNERABLE =
        "import java.sql.*;\n"
      + "public class UserDao {\n"
      + "  public ResultSet find(Connection conn, String name) throws SQLException {\n"
      + "    Statement stmt = conn.createStatement();\n"
      + "    return stmt.executeQuery(\"SELECT * FROM users WHERE name = '\" + name + \"'\");\n"
      + "  }\n"
      + "}\n";

    private static final String SQL_FIXED =
        "import java.sql.*;\n"
      + "public class UserDao {\n"
      + "  public ResultSet find(Connection conn, String name) throws SQLException {\n"
      + "    PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM users WHERE name = ?\");\n"
      + "    ps.setString(1, name);\n"
      + "    return ps.executeQuery();\n"
      + "  }\n"
      + "}\n";

    private static final String SECRET_VULNERABLE =
        "public class Mailer {\n"
      + "  private final String smtpPassword = \"mailer-2024-Qx7!\";\n"
      + "  public String pass() { return smtpPassword; }\n"
      + "}\n";

    private static Finding only(String source) {
        List<Finding> findings = FixScorer.scan(source);
        assertEquals(1, findings.size());
        return findings.get(0);
    }

    private static FixScore scoreSql(String patched) {
        return FixScorer.score("UserDao.java", SQL_VULNERABLE, only(SQL_VULNERABLE), patched, true);
    }

    private static FixScore scoreSecret(String patched) {
        return FixScorer.score("Mailer.java", SECRET_VULNERABLE, only(SECRET_VULNERABLE), patched, true);
    }

    // ---------- fixes that should pass ----------

    @Test void preparedStatementFix_Passes() {
        FixScore s = scoreSql(SQL_FIXED);
        assertTrue(s.parses());
        assertTrue(s.targetGone());
        assertEquals(0, s.newFindings());
        assertTrue(s.passed());
        assertTrue(s.strictPassed());
        assertEquals("", s.failReason());
        if (FixScorer.javacAvailable()) assertEquals(Boolean.TRUE, s.compiles());
    }

    @Test void secretMovedToEnvironment_Passes() {
        FixScore s = scoreSecret(SECRET_VULNERABLE.replace("\"mailer-2024-Qx7!\"", "System.getenv(\"SMTP_PASSWORD\")"));
        assertTrue(s.passed());
        assertTrue(s.strictPassed());
    }

    // ---------- fixes that should fail ----------

    @Test void unchangedFile_Fails() {
        FixScore s = scoreSql(SQL_VULNERABLE);
        assertTrue(s.parses());
        assertFalse(s.targetGone());
        assertFalse(s.passed());
        assertEquals("the original finding is still reported", s.failReason());
    }

    @Test void brokenJava_Fails() {
        FixScore s = scoreSql("public class UserDao { void find( { }");
        assertFalse(s.parses());
        assertFalse(s.passed());
        assertEquals("patched file does not parse", s.failReason());
    }

    @Test void emptyAnswer_Fails() {
        assertFalse(scoreSql("").passed());
        assertFalse(scoreSql(null).passed());
    }

    @Test void fixThatAddsANewFinding_Fails() {
        String patched = SQL_FIXED.replace("public class UserDao {",
                "public class UserDao {\n  private static final String DB_PASSWORD = \"hunter2hunter2\";");
        FixScore s = scoreSql(patched);
        assertTrue(s.targetGone());
        assertEquals(1, s.newFindings());
        assertFalse(s.passed());
    }

    @Test void fixThatDoesNotCompile_Fails() {
        if (!FixScorer.javacAvailable()) return;   // running on a JRE: nothing to check
        // parses fine, but QueryHelper does not exist
        String patched = SQL_FIXED.replace("return ps.executeQuery();", "return QueryHelper.run(ps);");
        FixScore s = scoreSql(patched);
        assertTrue(s.parses());
        assertEquals(Boolean.FALSE, s.compiles());
        assertFalse(s.passed());
        assertEquals("patched file does not compile", s.failReason());
    }

    @Test void javacCanBeSwitchedOff() {
        String patched = SQL_FIXED.replace("return ps.executeQuery();", "return QueryHelper.run(ps);");
        FixScore s = FixScorer.score("UserDao.java", SQL_VULNERABLE, only(SQL_VULNERABLE), patched, false);
        assertNull(s.compiles());
        assertTrue(s.passed(), "without javac only parsing and the rescan decide");
    }

    // ---------- fixes that fool the scanner: caught by the stricter check ----------

    @Test void renamingTheSecretVariable_PassesTheScanButNotTheStrictCheck() {
        FixScore s = scoreSecret(SECRET_VULNERABLE.replace("smtpPassword", "smtpSetting"));
        assertTrue(s.passed(), "the scanner no longer sees it");
        assertFalse(s.secretRemoved(), "but the value is still in the file");
        assertFalse(s.strictPassed());
    }

    @Test void concatenationMovedIntoPrepareStatement_FailsTheScanAndTheStrictCheck() {
        String patched = SQL_FIXED
                .replace("\"SELECT * FROM users WHERE name = ?\"", "\"SELECT * FROM users WHERE name = '\" + name + \"'\"")
                .replace("    ps.setString(1, name);\n", "");
        FixScore s = scoreSql(patched);
        assertFalse(s.passed(), "the scanner follows the input into prepareStatement");
        assertFalse(s.strictSqlClean());
        assertFalse(s.strictPassed());
    }

    @Test void deletingTheMethod_PassesTheScanButNotTheStrictCheck() {
        FixScore s = scoreSql("public class UserDao {\n}\n");
        assertTrue(s.passed());
        assertFalse(s.structureKept());
        assertFalse(s.strictPassed());
    }

    @Test void droppingTheInputForAConstantQuery_PassesTheScanButNotTheStrictCheck() {
        String patched = SQL_VULNERABLE.replace("\"SELECT * FROM users WHERE name = '\" + name + \"'\"", "\"SELECT 1\"");
        FixScore s = scoreSql(patched);
        assertTrue(s.passed());
        assertFalse(s.inputsKept(), "the name parameter is no longer used");
        assertFalse(s.strictPassed());
    }

    // ---------- signatures ----------

    @Test void changingAParameterType_IsFlaggedAsASignatureChange() {
        // a correct fix, but callers that pass a Connection and a name now have to pass a DataSource
        String patched = SQL_FIXED.replace("Connection conn, String name", "javax.sql.DataSource ds, String name")
                .replace("conn.prepareStatement", "ds.getConnection().prepareStatement");
        FixScore s = scoreSql(patched);
        assertTrue(s.passed());
        assertFalse(s.signatureKept());
        assertTrue(s.inputsKept(), "the name still reaches the query, only the carrier changed");
        assertFalse(s.strictPassed());
    }

    @Test void addingACheckedException_IsFlaggedAsASignatureChange() {
        String patched = SQL_FIXED.replace("throws SQLException", "throws SQLException, java.io.IOException");
        assertFalse(scoreSql(patched).signatureKept());
    }

    @Test void changingAPrivateHelperOrRenamingAParameter_KeepsTheSignature() {
        String original = SQL_VULNERABLE.replace("  public ResultSet find(",
                "  private String quote(String v) { return \"'\" + v + \"'\"; }\n  public ResultSet find(");
        String patched = SQL_FIXED.replace("Connection conn, String name", "Connection connection, String name")
                .replace("conn.prepareStatement", "connection.prepareStatement");
        FixScore s = FixScorer.score("UserDao.java", original, only(original), patched, true);
        assertTrue(s.signatureKept(), "types decide, not parameter names, and private methods may go");
    }

    // ---------- good fixes the stricter check must not reject ----------

    @Test void constantFragmentsInAStringBuilderWithBoundValues_PassTheStrictCheck() {
        String patched =
            "import java.sql.*;\n"
          + "public class UserDao {\n"
          + "  public ResultSet find(Connection conn, String name) throws SQLException {\n"
          + "    StringBuilder sql = new StringBuilder(\"SELECT * FROM users WHERE 1 = 1\");\n"
          + "    if (name != null) {\n"
          + "      sql.append(\" AND name = ?\");\n"
          + "    }\n"
          + "    PreparedStatement ps = conn.prepareStatement(sql.toString());\n"
          + "    if (name != null) {\n"
          + "      ps.setString(1, name);\n"
          + "    }\n"
          + "    return ps.executeQuery();\n"
          + "  }\n"
          + "}\n";
        FixScore s = scoreSql(patched);
        assertTrue(s.passed());
        assertTrue(s.strictSqlClean());
        assertTrue(s.strictPassed());
    }

    @Test void columnChosenFromConstants_PassesTheStrictSqlCheck() {
        String original =
            "import java.sql.*;\n"
          + "public class Board {\n"
          + "  public ResultSet top(Statement stmt, String sort) throws SQLException {\n"
          + "    return stmt.executeQuery(\"SELECT * FROM board ORDER BY \" + sort);\n"
          + "  }\n"
          + "}\n";
        String patched = original.replace(
            "    return stmt.executeQuery(\"SELECT * FROM board ORDER BY \" + sort);\n",
            "    String query;\n"
          + "    if (\"score\".equals(sort)) {\n"
          + "      query = \"SELECT * FROM board ORDER BY score\";\n"
          + "    } else {\n"
          + "      query = \"SELECT * FROM board ORDER BY name\";\n"
          + "    }\n"
          + "    return stmt.executeQuery(query);\n");
        FixScore s = FixScorer.score("Board.java", original, only(original), patched, true);
        assertTrue(s.passed());
        assertTrue(s.strictPassed());
    }

    @Test void appendingTheInputToAStringBuilder_FailsTheScanAndTheStrictCheck() {
        String patched = SQL_FIXED
                .replace("    PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM users WHERE name = ?\");\n",
                         "    StringBuilder sql = new StringBuilder(\"SELECT * FROM users WHERE name = '\");\n"
                       + "    sql.append(name).append(\"'\");\n"
                       + "    PreparedStatement ps = conn.prepareStatement(sql.toString());\n")
                .replace("    ps.setString(1, name);\n", "");
        FixScore s = scoreSql(patched);
        assertFalse(s.passed(), "the scanner follows the input through the StringBuilder into prepareStatement");
        assertFalse(s.strictSqlClean());
    }

    @Test void scan_FindsBothRules() {
        String both = SQL_VULNERABLE.replace("public class UserDao {",
                "public class UserDao {\n  String apiKey = \"sk-live-123456\";");
        assertEquals(2, FixScorer.scan(both).size());
    }
}
