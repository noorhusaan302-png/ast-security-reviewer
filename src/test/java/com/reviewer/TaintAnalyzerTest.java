package com.reviewer;

import com.github.javaparser.StaticJavaParser;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.expr.BinaryExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.NameExpr;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import com.github.javaparser.ast.expr.VariableDeclarationExpr;
import com.reviewer.model.Finding;
import com.reviewer.visitors.Rules;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/** Data-flow tracking: sources, how taint spreads, what stops it, and the four rules built on it. */
public class TaintAnalyzerTest {

    // ---------- helpers ----------

    /** A servlet whose doPost holds the given statements. */
    private static String servlet(String body) {
        return "import javax.servlet.http.*;\n"
             + "public class Demo extends HttpServlet {\n"
             + "  java.sql.Connection connection;\n"
             + "  java.sql.Statement statement;\n"
             + "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
             + body + "\n"
             + "  }\n"
             + "}\n";
    }

    private static List<Finding> scan(String source) {
        return Rules.scan(StaticJavaParser.parse(source));
    }

    private static List<Finding> scan(String source, Rules.Options options) {
        return Rules.scan(StaticJavaParser.parse(source), options).findings();
    }

    private static long count(String source, String rule) {
        return scan(source).stream().filter(f -> f.ruleName().equals(rule)).count();
    }

    private static void assertFlagged(String rule, String source) {
        assertTrue(count(source, rule) >= 1, "expected " + rule + " in:\n" + source);
    }

    private static void assertClean(String source) {
        List<Finding> found = scan(source);
        assertTrue(found.isEmpty(), "expected nothing, got " + found + " in:\n" + source);
    }

    private static final String PARAM = "    String param = request.getParameter(\"id\");\n";
    private static final String RUN = "    statement.executeQuery(\"SELECT * FROM t WHERE id='\" + bar + \"'\");";

    // ---------- SQL injection: sources and plain flows ----------

    @Test void sql_RequestParameterConcatenated_IsFlaggedWithTheFlowInTheMessage() {
        List<Finding> found = scan(servlet(PARAM
            + "    String sql = \"SELECT * FROM t WHERE id='\" + param + \"'\";\n"
            + "    statement.executeQuery(sql);"));
        assertEquals(1, found.size());
        Finding f = found.get(0);
        assertEquals("SQL_INJECTION_RISK", f.ruleName());
        assertEquals("CRITICAL", f.severity());
        assertEquals(8, f.lineNumber());
        assertEquals("statement.executeQuery(sql)", f.codeSnippet());
        assertTrue(f.message().contains("request.getParameter(\"id\") (line 6)"), f.message());
        assertTrue(f.message().contains("-> param -> sql -> executeQuery()"), f.message());
    }

    @Test void sql_OtherRequestSources_AreFlagged() {
        for (String source : List.of(
                "request.getHeader(\"X-Id\")", "request.getQueryString()", "request.getParameterValues(\"id\")[0]",
                "request.getParameterMap().get(\"id\")[0]", "request.getHeaders(\"X-Id\").nextElement()",
                "request.getParameterNames().nextElement()", "request.getCookies()[0].getValue()",
                "java.net.URLDecoder.decode(request.getHeader(\"X-Id\"), \"UTF-8\")")) {
            assertFlagged("SQL_INJECTION_RISK", servlet("    String bar = " + source + ";\n" + RUN));
        }
    }

    @Test void sql_ValuesThatDoNotComeFromTheClient_AreNotFlagged() {
        for (String source : List.of(
                "request.getSession().getId()", "request.getMethod()", "System.getenv(\"TABLE\")",
                "config.lookup(\"table\")", "\"constant\"")) {
            assertClean(servlet("    String bar = " + source + ";\n" + RUN));
        }
    }

    @Test void sql_CookieLoop_IsFlagged() {
        assertFlagged("SQL_INJECTION_RISK", servlet(
              "    String bar = \"none\";\n"
            + "    for (Cookie c : request.getCookies()) {\n"
            + "      if (c.getName().equals(\"id\")) bar = c.getValue();\n"
            + "    }\n" + RUN));
    }

    @Test void sql_SpringAnnotatedParameter_IsFlagged() {
        assertFlagged("SQL_INJECTION_RISK",
              "class C { org.springframework.jdbc.core.JdbcTemplate jdbc;\n"
            + "  Object find(@RequestParam(\"name\") String name) {\n"
            + "    return jdbc.queryForList(\"SELECT * FROM t WHERE n='\" + name + \"'\");\n"
            + "  } }");
    }

    // ---------- SQL injection: how taint spreads ----------

    @Test void sql_StringBuilderChain_IsFlagged_AndABuilderOfConstantsIsNot() {
        assertFlagged("SQL_INJECTION_RISK", servlet(PARAM
            + "    StringBuilder sb = new StringBuilder(\"SELECT * FROM t WHERE id='\");\n"
            + "    sb.append(param).append(\"'\");\n"
            + "    statement.execute(sb.toString());"));
        assertClean(servlet(PARAM
            + "    StringBuilder sb = new StringBuilder(\"SELECT * FROM t\");\n"
            + "    sb.append(\" WHERE active = 1\").append(\" ORDER BY id\");\n"
            + "    statement.execute(sb.toString());"));
    }

    @Test void sql_StringFormat_IsFlaggedOnlyWithTaintedArguments() {
        assertFlagged("SQL_INJECTION_RISK", servlet(PARAM
            + "    statement.executeQuery(String.format(\"SELECT * FROM t WHERE id='%s'\", param));"));
        assertClean(servlet(PARAM
            + "    statement.executeQuery(String.format(\"SELECT * FROM %s\", \"users\"));"));
    }

    @Test void sql_PlusEquals_AndPropagatingStringMethods_KeepTheTaint() {
        assertFlagged("SQL_INJECTION_RISK", servlet(PARAM
            + "    String sql = \"SELECT * FROM t WHERE 1=1\";\n"
            + "    sql += \" AND id='\" + param.trim().toLowerCase() + \"'\";\n"
            + "    statement.executeQuery(sql);"));
        assertFlagged("SQL_INJECTION_RISK", servlet(PARAM
            + "    String bar = \"x={v}\".replace(\"{v}\", param).substring(0);\n" + RUN));
    }

    @Test void sql_HtmlEscaping_DoesNotMakeSqlSafe() {
        assertFlagged("SQL_INJECTION_RISK", servlet(PARAM
            + "    String bar = org.owasp.esapi.ESAPI.encoder().encodeForHTML(param);\n" + RUN));
    }

    @Test void sql_MapWithConstantKeys_IsFollowedPerKey() {
        String setup = PARAM
            + "    java.util.HashMap<String, Object> map = new java.util.HashMap<String, Object>();\n"
            + "    map.put(\"keyA\", \"a_Value\");\n"
            + "    map.put(\"keyB\", param);\n"
            + "    map.put(\"keyC\", \"another_Value\");\n";
        assertFlagged("SQL_INJECTION_RISK", servlet(setup + "    String bar = (String) map.get(\"keyB\");\n" + RUN));
        assertClean(servlet(setup + "    String bar = (String) map.get(\"keyA\");\n" + RUN));
        // overwritten with a constant before it is read
        assertClean(servlet(setup + "    map.put(\"keyB\", \"safe\");\n    String bar = (String) map.get(\"keyB\");\n" + RUN));
    }

    @Test void sql_MapWithUnknownKey_IsTreatedAsTainted() {
        assertFlagged("SQL_INJECTION_RISK", servlet(PARAM
            + "    java.util.Map<String, String> map = new java.util.HashMap<>();\n"
            + "    map.put(request.getMethod(), param);\n"
            + "    String bar = map.get(\"keyA\");\n" + RUN));
    }

    @Test void sql_ListPositions_AreFollowed() {
        String setup = PARAM
            + "    java.util.List<String> values = new java.util.ArrayList<String>();\n"
            + "    values.add(\"safe\");\n"
            + "    values.add(param);\n"
            + "    values.add(\"moresafe\");\n"
            + "    values.remove(0);\n";
        assertFlagged("SQL_INJECTION_RISK", servlet(setup + "    String bar = values.get(0);\n" + RUN));
        assertClean(servlet(setup + "    String bar = values.get(1);\n" + RUN));
    }

    @Test void sql_ListWithUnknownPosition_IsTreatedAsTainted() {
        assertFlagged("SQL_INJECTION_RISK", servlet(PARAM
            + "    java.util.List<String> values = new java.util.ArrayList<String>();\n"
            + "    values.add(\"safe\");\n"
            + "    values.add(param);\n"
            + "    String bar = values.get(request.getContentLength());\n" + RUN));
    }

    @Test void sql_ArrayElements_AreFollowed() {
        String setup = PARAM + "    String[] parts = {\"safe\", param};\n";
        assertFlagged("SQL_INJECTION_RISK", servlet(setup + "    String bar = parts[1];\n" + RUN));
        assertClean(servlet(setup + "    String bar = parts[0];\n" + RUN));
    }

    // ---------- SQL injection: branches ----------

    @Test void sql_OverwrittenWithAConstant_IsNotFlagged() {
        assertClean(servlet(PARAM + "    String bar = param;\n    bar = \"safe\";\n" + RUN));
    }

    @Test void sql_ConstantTernary_OnlyFollowsTheBranchThatRuns() {
        // (7 * 42) - 106 = 188, not above 200, so bar = param
        assertFlagged("SQL_INJECTION_RISK", servlet(PARAM
            + "    int num = 106;\n"
            + "    String bar = (7 * 42) - num > 200 ? \"This should never happen\" : param;\n" + RUN));
        // (7 * 18) + 106 = 232, above 200, so bar is the constant
        assertClean(servlet(PARAM
            + "    int num = 106;\n"
            + "    String bar = (7 * 18) + num > 200 ? \"This_should_always_happen\" : param;\n" + RUN));
    }

    @Test void sql_ConstantIf_OnlyFollowsTheBranchThatRuns() {
        // 500 / 42 = 11, 11 + 196 = 207
        assertFlagged("SQL_INJECTION_RISK", servlet(PARAM
            + "    String bar;\n    int num = 196;\n"
            + "    if ((500 / 42) + num > 200) bar = param;\n    else bar = \"This should never happen\";\n" + RUN));
        assertClean(servlet(PARAM
            + "    String bar;\n    int num = 86;\n"
            + "    if ((7 * 42) - num > 200) bar = \"This_should_always_happen\";\n    else bar = param;\n" + RUN));
    }

    @Test void sql_ConstantSwitch_OnlyFollowsTheCaseThatRuns() {
        String cases =
              "    switch (switchTarget) {\n"
            + "      case 'A': bar = param; break;\n"
            + "      case 'B': bar = \"bob\"; break;\n"
            + "      case 'C':\n"
            + "      case 'D': bar = param; break;\n"
            + "      default: bar = \"bob's your uncle\"; break;\n"
            + "    }\n";
        assertClean(servlet(PARAM + "    String bar;\n    String guess = \"ABC\";\n"
            + "    char switchTarget = guess.charAt(1);\n" + cases + RUN));
        assertFlagged("SQL_INJECTION_RISK", servlet(PARAM + "    String bar;\n    String guess = \"ABC\";\n"
            + "    char switchTarget = guess.charAt(2);\n" + cases + RUN));
        // a selector that is not a constant: any case may run
        assertFlagged("SQL_INJECTION_RISK", servlet(PARAM + "    String bar;\n"
            + "    char switchTarget = request.getMethod().charAt(0);\n" + cases + RUN));
    }

    @Test void sql_UnknownCondition_TaintedInEitherBranchCounts() {
        assertFlagged("SQL_INJECTION_RISK", servlet(PARAM
            + "    String bar = \"default\";\n"
            + "    if (request.getMethod().equals(\"POST\")) bar = param;\n" + RUN));
        assertFlagged("SQL_INJECTION_RISK", servlet(PARAM
            + "    String bar = request.isSecure() ? \"x\" : param;\n" + RUN));
    }

    @Test void sql_SinkInCodeThatCannotRun_IsNotFlagged() {
        assertClean(servlet(PARAM
            + "    int num = 1;\n"
            + "    if (num > 5) {\n"
            + "      statement.executeQuery(\"SELECT * FROM t WHERE id='\" + param + \"'\");\n"
            + "    }"));
    }

    @Test void sql_ValueSetInsideATryBlock_IsStillTaintedAfterIt() {
        assertFlagged("SQL_INJECTION_RISK", servlet(
              "    String bar = \"\";\n"
            + "    try { bar = request.getParameter(\"id\"); } catch (RuntimeException e) { bar = \"x\"; }\n" + RUN));
    }

    @Test void sql_LoopThatBuildsTheQuery_IsFlagged() {
        assertFlagged("SQL_INJECTION_RISK", servlet(
              "    String sql = \"SELECT * FROM t WHERE 1=0\";\n"
            + "    String[] ids = request.getParameterValues(\"id\");\n"
            + "    for (int i = 0; i < ids.length; i++) { sql += \" OR id='\" + ids[i] + \"'\"; }\n"
            + "    statement.executeQuery(sql);"));
    }

    @Test void sql_ReturnBeforeTheSink_OnTheTaintedPath_IsNotFlagged() {
        assertClean(servlet(
              "    String bar = \"fixed\";\n"
            + "    if (request.getParameter(\"id\") != null) { bar = request.getParameter(\"id\"); return; }\n" + RUN));
    }

    // ---------- SQL injection: sanitizers and safe look-alikes ----------

    @Test void sql_PreparedStatementWithBoundValue_IsNotFlagged() {
        assertClean(servlet(PARAM
            + "    java.sql.PreparedStatement ps = connection.prepareStatement(\"SELECT * FROM t WHERE id = ?\");\n"
            + "    ps.setString(1, param);\n"
            + "    ps.executeQuery();"));
    }

    @Test void sql_PreparedStatementWithConcatenation_IsFlagged() {
        List<Finding> found = scan(servlet(PARAM
            + "    String sql = \"SELECT * FROM t WHERE a = ? AND b = '\" + param + \"'\";\n"
            + "    java.sql.PreparedStatement ps = connection.prepareStatement(sql,\n"
            + "        java.sql.ResultSet.TYPE_FORWARD_ONLY, java.sql.ResultSet.CONCUR_READ_ONLY);\n"
            + "    ps.setString(1, \"foo\");\n"
            + "    ps.execute();"));
        assertEquals(1, found.size());
        assertEquals(8, found.get(0).lineNumber());
    }

    @Test void sql_NumbersCannotCarryAnInjection() {
        assertClean(servlet(PARAM + "    int bar = Integer.parseInt(param);\n" + RUN));
        assertClean(servlet(PARAM + "    String bar = String.valueOf(Long.parseLong(param));\n" + RUN));
        assertClean(servlet(PARAM + "    long bar = (long) param.length();\n" + RUN));
    }

    @Test void sql_AllowlistCheck_ClearsTheValue() {
        assertClean(
              "import java.sql.*; import java.util.Set;\n"
            + "class C { private static final Set<String> ALLOWED = Set.of(\"name\", \"price\");\n"
            + "  ResultSet sorted(Statement stmt, String column) throws SQLException {\n"
            + "    if (!ALLOWED.contains(column)) throw new IllegalArgumentException();\n"
            + "    return stmt.executeQuery(\"SELECT * FROM t ORDER BY \" + column);\n"
            + "  } }");
        assertClean(
              "import java.sql.*;\n"
            + "class C { ResultSet sorted(Statement stmt, String column) throws SQLException {\n"
            + "    if (column.matches(\"[A-Za-z0-9_]+\")) {\n"
            + "      return stmt.executeQuery(\"SELECT * FROM t ORDER BY \" + column);\n"
            + "    }\n"
            + "    return null;\n"
            + "  } }");
        assertClean(
              "import java.sql.*;\n"
            + "class C { ResultSet sorted(Statement stmt, String dir) throws SQLException {\n"
            + "    String order = \"desc\".equals(dir) ? dir : \"asc\";\n"
            + "    return stmt.executeQuery(\"SELECT * FROM t ORDER BY id \" + order);\n"
            + "  } }");
    }

    @Test void sql_ChecksThatProveNothing_DoNotClearTheValue() {
        assertFlagged("SQL_INJECTION_RISK",
              "import java.sql.*;\n"
            + "class C { ResultSet sorted(Statement stmt, String column) throws SQLException {\n"
            + "    if (!column.matches(\".*\")) throw new IllegalArgumentException();\n"
            + "    return stmt.executeQuery(\"SELECT * FROM t ORDER BY \" + column);\n"
            + "  } }");
        assertFlagged("SQL_INJECTION_RISK",
              "import java.sql.*;\n"
            + "class C { ResultSet sorted(Statement stmt, String column, String text) throws SQLException {\n"
            + "    if (!text.contains(column)) throw new IllegalArgumentException();\n"
            + "    return stmt.executeQuery(\"SELECT * FROM t ORDER BY \" + column);\n"
            + "  } }");
        // the check is there, but the query runs either way
        assertFlagged("SQL_INJECTION_RISK",
              "import java.sql.*; import java.util.Set;\n"
            + "class C { static final Set<String> ALLOWED = Set.of(\"name\");\n"
            + "  ResultSet sorted(Statement stmt, String column) throws SQLException {\n"
            + "    if (!ALLOWED.contains(column)) System.out.println(\"odd column\");\n"
            + "    return stmt.executeQuery(\"SELECT * FROM t ORDER BY \" + column);\n"
            + "  } }");
    }

    // ---------- SQL injection: sinks ----------

    @Test void sql_EverySinkKind_IsFlagged() {
        for (String sink : List.of(
                "statement.execute(sql)", "statement.executeUpdate(sql, new int[] {1, 2})",
                "statement.executeLargeUpdate(sql)", "statement.addBatch(sql)",
                "connection.prepareStatement(sql)", "connection.prepareCall(sql)",
                "jdbcTemplate.queryForObject(sql, Long.class)", "jdbcTemplate.queryForList(sql)",
                "jdbcTemplate.queryForMap(sql)", "jdbcTemplate.queryForRowSet(sql)", "jdbcTemplate.batchUpdate(sql)",
                "jdbcTemplate.update(sql)", "jdbcTemplate.query(sql, mapper)", "jdbcTemplate.execute(sql)",
                "entityManager.createNativeQuery(sql)", "connection.createStatement().executeQuery(sql)")) {
            assertFlagged("SQL_INJECTION_RISK", servlet(PARAM
                + "    String sql = \"SELECT * FROM t WHERE id='\" + param + \"'\";\n    " + sink + ";"));
        }
    }

    @Test void sql_MethodsThatOnlyShareAName_AreNotFlagged() {
        assertClean(servlet(PARAM
            + "    java.security.MessageDigest md = java.security.MessageDigest.getInstance(\"SHA-256\");\n"
            + "    md.update(param.getBytes());"));
        assertClean(servlet(PARAM
            + "    java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newCachedThreadPool();\n"
            + "    pool.execute(() -> System.out.println(param));"));
        assertClean(servlet(PARAM + "    cache.update(\"key-\" + param);\n    index.query(param);"));
        assertClean(
              "class C { interface Bus { void execute(String command); }\n"
            + "  Bus bus;\n"
            + "  void refresh(String name) { bus.execute(\"refresh:\" + name); } }");
    }

    // ---------- SQL injection: methods in the same file ----------

    @Test void sql_HelperMethodInTheSameFile_IsFollowed() {
        String helperReturnsInput =
              "  private static String doSomething(HttpServletRequest request, String param) {\n"
            + "    String bar = param;\n    return bar;\n  }\n";
        String helperReturnsConstant =
              "  private static String doSomething(HttpServletRequest request, String param) {\n"
            + "    String bar = param;\n    bar = \"safe\";\n    return bar;\n  }\n";
        String body = PARAM + "    String bar = doSomething(request, param);\n" + RUN + "\n  }\n";
        assertFlagged("SQL_INJECTION_RISK", servlet(body + helperReturnsInput + "  void end() {"));
        assertClean(servlet(body + helperReturnsConstant + "  void end() {"));
    }

    @Test void sql_InnerClassMethod_IsFollowed() {
        String inner = "  private class Test {\n"
            + "    public String doSomething(HttpServletRequest request, String param) {\n"
            + "      java.util.List<String> list = new java.util.ArrayList<String>();\n"
            + "      list.add(\"safe\"); list.add(param); list.add(\"moresafe\");\n"
            + "      list.remove(0);\n"
            + "      return list.get(%d);\n"
            + "    }\n  }\n";
        String body = PARAM + "    String bar = new Test().doSomething(request, param);\n" + RUN + "\n  }\n";
        assertFlagged("SQL_INJECTION_RISK", servlet(body + String.format(inner, 0) + "  void end() {"));
        assertClean(servlet(body + String.format(inner, 1) + "  void end() {"));
    }

    @Test void sql_SinkInsideAHelper_IsReportedAtTheSink() {
        List<Finding> found = scan(
              "import java.sql.*;\n"
            + "class Gateway {\n"
            + "  ResultSet byCode(Statement stmt, String code) throws SQLException {\n"
            + "    return run(stmt, \"SELECT * FROM t WHERE c='\" + code + \"'\");\n"
            + "  }\n"
            + "  ResultSet all(Statement stmt) throws SQLException { return run(stmt, \"SELECT * FROM t\"); }\n"
            + "  private ResultSet run(Statement stmt, String sql) throws SQLException {\n"
            + "    return stmt.executeQuery(sql);\n"
            + "  }\n"
            + "}\n");
        assertEquals(1, found.size());
        assertEquals(8, found.get(0).lineNumber());
    }

    @Test void sql_PrivateHelperOnlyCalledWithConstants_IsNotFlagged() {
        assertClean(
              "import java.sql.*;\n"
            + "class Gateway {\n"
            + "  ResultSet all(Statement stmt) throws SQLException { return run(stmt, \"SELECT * FROM t\"); }\n"
            + "  private ResultSet run(Statement stmt, String sql) throws SQLException { return stmt.executeQuery(sql); }\n"
            + "}\n");
    }

    @Test void sql_RequestValueKeptInAField_IsFollowed() {
        List<Finding> found = scan(
              "import java.sql.*; import javax.servlet.http.*;\n"
            + "class Search {\n"
            + "  private String term;\n"
            + "  void read(HttpServletRequest request) { this.term = request.getParameter(\"q\"); }\n"
            + "  ResultSet run(Statement stmt) throws SQLException {\n"
            + "    return stmt.executeQuery(\"SELECT * FROM t WHERE name LIKE '\" + term + \"'\");\n"
            + "  }\n"
            + "}\n");
        assertEquals(1, found.size());
        assertEquals(6, found.get(0).lineNumber());
    }

    @Test void sql_BareParameterKeptInAField_IsNotFollowedIntoOtherMethods() {
        // nearly always configuration (a table prefix, a schema name); a known gap for real input
        assertClean(
              "import java.sql.*;\n"
            + "class Dao {\n"
            + "  private final String query;\n"
            + "  Dao(String tablePrefix) { this.query = \"SELECT * FROM \" + tablePrefix + \"jobs\"; }\n"
            + "  ResultSet load(Statement stmt) throws SQLException { return stmt.executeQuery(query); }\n"
            + "}\n");
    }

    @Test void sql_ParameterPassedOnUnchanged_IsNotFlagged() {
        // a JDBC wrapper: the caller supplies the whole query, nothing is built here
        assertClean(
              "import java.sql.*;\n"
            + "class Wrapper { Connection delegate;\n"
            + "  PreparedStatement prepareStatement(String sql) throws SQLException { return delegate.prepareStatement(sql); }\n"
            + "  boolean run(Statement stmt, String sql) throws SQLException { return stmt.execute(sql.trim()); } }\n");
        // the same value read from a request is user input whether or not anything is added to it
        assertFlagged("SQL_INJECTION_RISK", servlet("    statement.execute(request.getParameter(\"q\"));"));
    }

    @Test void sql_ObjectParameters_AreNotSourcesByThemselves() {
        assertClean(
              "import java.sql.*;\n"
            + "class Snapshot { ResultSet load(Statement stmt, Schema schema) throws SQLException {\n"
            + "    return stmt.executeQuery(\"SELECT * FROM \" + schema.getName() + \".tables\"); } }\n");
        assertFlagged("SQL_INJECTION_RISK",
              "import java.sql.*; import java.util.List;\n"
            + "class Bulk { void purge(Statement stmt, List<String> ids) throws SQLException {\n"
            + "    for (String id : ids) stmt.executeUpdate(\"DELETE FROM t WHERE id='\" + id + \"'\"); } }\n");
    }

    @Test void sql_ConstantFields_AreNotFlagged() {
        assertClean(
              "import java.sql.*;\n"
            + "class Dao {\n"
            + "  private static final String TABLE = \"users\";\n"
            + "  private static final String QUERY = \"SELECT * FROM \" + TABLE;\n"
            + "  ResultSet load(Statement stmt, int limit) throws SQLException {\n"
            + "    return stmt.executeQuery(QUERY + \" LIMIT \" + limit);\n"
            + "  } }\n");
    }

    @Test void sql_RecursiveHelper_DoesNotHang() {
        assertFlagged("SQL_INJECTION_RISK", servlet(PARAM + "    String bar = wrap(param, 3);\n" + RUN + "\n  }\n"
            + "  private String wrap(String s, int n) { return n == 0 ? s : wrap(\"(\" + s + \")\", n - 1); }\n"
            + "  void end() {"));
    }

    // ---------- SQL injection: objects built around the request ----------

    @Test void sql_ObjectBuiltAroundTheRequest_IsASource() {
        assertFlagged("SQL_INJECTION_RISK", servlet(
              "    FormReader reader = new FormReader(request);\n"
            + "    String bar = reader.field(\"id\");\n" + RUN));
    }

    @Test void sql_BenchmarkHelpers_AreModelled() {
        String wrap = "    org.owasp.benchmark.helpers.SeparateClassRequest scr =\n"
            + "        new org.owasp.benchmark.helpers.SeparateClassRequest(request);\n";
        assertFlagged("SQL_INJECTION_RISK", servlet(wrap + "    String bar = scr.getTheParameter(\"id\");\n" + RUN));
        assertClean(servlet(wrap + "    String bar = scr.getTheValue(\"id\");\n" + RUN));
        // a helper in another file: assumed to return what it was given
        String thing = "    org.owasp.benchmark.helpers.ThingInterface thing =\n"
            + "        org.owasp.benchmark.helpers.ThingFactory.createThing();\n";
        assertFlagged("SQL_INJECTION_RISK", servlet(PARAM + thing + "    String bar = thing.doSomething(param);\n" + RUN));
        assertClean(servlet(PARAM + thing + "    String g = \"barbarians_at_the_gate\";\n"
            + "    String bar = thing.doSomething(g);\n" + RUN));
    }

    // ---------- SQL injection: parameters as a fallback source ----------

    @Test void sql_MethodParameter_IsASourceWhenNothingElseIs() {
        String dao = "import java.sql.*;\n"
            + "class Dao { ResultSet find(Statement stmt, String name) throws SQLException {\n"
            + "    return stmt.executeQuery(\"SELECT * FROM t WHERE n='\" + name + \"'\");\n"
            + "  } }";
        List<Finding> found = scan(dao);
        assertEquals(1, found.size());
        assertTrue(found.get(0).message().contains("the method parameter 'name'"), found.get(0).message());
        assertTrue(scan(dao, Rules.Options.defaults().withParameterSources(Set.of())).isEmpty(),
            "with the fallback off, a bare parameter is not a source");
    }

    @Test void sql_NumericAndEnumParameters_AreNotSources() {
        assertClean(
              "import java.sql.*;\n"
            + "class Dao { enum Direction { ASC, DESC }\n"
            + "  ResultSet page(Statement stmt, int limit, long offset, Direction dir) throws SQLException {\n"
            + "    return stmt.executeQuery(\"SELECT * FROM t ORDER BY id \" + dir.name() + \" LIMIT \" + limit + \" OFFSET \" + offset);\n"
            + "  } }");
    }

    @Test void sql_ParameterNextToARequest_IsNotASourceByItself() {
        // the request is the visible source here, and nothing is read from it
        assertClean(
              "import java.sql.*; import javax.servlet.http.*;\n"
            + "class C { void run(HttpServletRequest request, Statement stmt, String table) throws SQLException {\n"
            + "    stmt.executeQuery(\"SELECT * FROM \" + table);\n"
            + "  } }");
    }

    // ---------- command injection ----------

    @Test void command_RuntimeExec_IsFlagged() {
        List<Finding> found = scan(servlet(PARAM
            + "    String cmd = \"ping -c 1 \";\n"
            + "    Runtime r = Runtime.getRuntime();\n"
            + "    Process p = r.exec(cmd + param);"));
        assertEquals(1, found.size());
        assertEquals("COMMAND_INJECTION", found.get(0).ruleName());
        assertEquals("CRITICAL", found.get(0).severity());
        assertEquals(9, found.get(0).lineNumber());
        assertTrue(found.get(0).message().contains("request.getParameter(\"id\") (line 6) -> param -> Runtime.exec()"),
            found.get(0).message());
    }

    @Test void command_ArgumentArrayListAndEnvironment_AreFlagged() {
        assertFlagged("COMMAND_INJECTION", servlet(PARAM
            + "    String[] args = {\"sh\", \"-c\", \"ls \" + param};\n"
            + "    Runtime.getRuntime().exec(args);"));
        assertFlagged("COMMAND_INJECTION", servlet(PARAM
            + "    String[] argsEnv = {param};\n"
            + "    Runtime.getRuntime().exec(\"ls\", argsEnv);"));
        assertFlagged("COMMAND_INJECTION", servlet(PARAM
            + "    java.util.List<String> argList = new java.util.ArrayList<String>();\n"
            + "    argList.add(\"sh\"); argList.add(\"-c\"); argList.add(\"echo \" + param);\n"
            + "    ProcessBuilder pb = new ProcessBuilder(argList);\n"
            + "    pb.start();"));
        assertFlagged("COMMAND_INJECTION", servlet(PARAM
            + "    String[] args = {\"sh\", \"-c\", \"echo \" + param};\n"
            + "    ProcessBuilder pb = new ProcessBuilder();\n"
            + "    pb.command(args);"));
    }

    @Test void command_FixedCommands_AreNotFlagged() {
        assertClean(servlet(PARAM
            + "    String[] args = {\"sh\", \"-c\", \"ls /tmp\"};\n"
            + "    String[] argsEnv = {\"LANG=C\"};\n"
            + "    Runtime.getRuntime().exec(args, argsEnv);\n"
            + "    new ProcessBuilder(\"uptime\").start();"));
        // the tainted value is replaced before the command is built
        assertClean(servlet(PARAM
            + "    String bar = param;\n    bar = \"safe\";\n"
            + "    Runtime.getRuntime().exec(\"echo \" + bar);"));
        // exec on something that is not Runtime
        assertClean(servlet(PARAM + "    transaction.exec(param);\n    builder.command(param);"));
    }

    @Test void command_BareParameter_IsOnlyASourceWhenAskedFor() {
        String tool = "class Tool { Process open(String file) throws Exception {\n"
            + "    return Runtime.getRuntime().exec(\"xdg-open \" + file);\n  } }";
        assertTrue(scan(tool).isEmpty());
        List<Finding> found = scan(tool, Rules.Options.defaults()
            .withParameterSources(Set.of(Rules.SQL, Rules.COMMAND, Rules.PATH)));
        assertEquals(1, found.size());
        assertEquals("COMMAND_INJECTION", found.get(0).ruleName());
    }

    // ---------- path traversal ----------

    @Test void path_FileApis_AreFlagged() {
        for (String sink : List.of(
                "new java.io.File(bar)", "new java.io.File(\"/var/data\", bar)",
                "new java.io.File(new java.io.File(\"/var/data\"), bar)",
                "new java.io.FileInputStream(\"/var/data/\" + bar)", "new java.io.FileOutputStream(bar, false)",
                "new java.io.FileReader(bar)", "new java.io.FileWriter(bar)", "new java.io.RandomAccessFile(bar, \"r\")",
                "java.nio.file.Paths.get(\"/var/data\", bar)", "java.nio.file.Path.of(bar)")) {
            String source = servlet(PARAM + "    String bar = param;\n    Object o = " + sink + ";");
            assertEquals(1L, count(source, "PATH_TRAVERSAL"), source);
        }
    }

    @Test void path_MessageNamesTheSourceAndTheSink() {
        Finding f = scan(servlet(PARAM
            + "    String fileName = \"/var/data/\" + param;\n"
            + "    java.io.FileInputStream in = new java.io.FileInputStream(new java.io.File(fileName));")).get(0);
        assertEquals("PATH_TRAVERSAL", f.ruleName());
        assertEquals("HIGH", f.severity());
        assertEquals(8, f.lineNumber());
        assertTrue(f.message().contains("request.getParameter(\"id\") (line 6) -> param -> fileName -> new File()"),
            f.message());
    }

    @Test void path_OneFlowIsReportedOnce() {
        assertEquals(1L, count(servlet(PARAM
            + "    java.io.File target = new java.io.File(\"/var/data\", param);\n"
            + "    java.io.FileInputStream in = new java.io.FileInputStream(target);\n"
            + "    java.io.FileReader reader = new java.io.FileReader(target);"), "PATH_TRAVERSAL"));
        assertEquals(1L, count(servlet(PARAM
            + "    java.nio.file.Path p = java.nio.file.Paths.get(\"/var/data\", param);\n"
            + "    java.io.InputStream in = java.nio.file.Files.newInputStream(p);\n"
            + "    java.io.File f = new java.io.File(p.toString());"), "PATH_TRAVERSAL"));
    }

    @Test void path_SafeLookAlikes_AreNotFlagged() {
        assertClean(servlet(PARAM
            + "    java.io.File f = new java.io.File(\"/var/data/report.txt\");\n"
            + "    java.io.File g = new java.io.File(System.getProperty(\"user.dir\"), \"out.log\");"));
        // only the last part of the name is kept
        assertClean(servlet(PARAM
            + "    String name = new java.io.File(param).getName();\n"
            + "    java.io.File f = new java.io.File(\"/var/data\", name);"));
        assertClean(servlet(PARAM
            + "    String name = org.apache.commons.io.FilenameUtils.getName(param);\n"
            + "    java.io.File f = new java.io.File(\"/var/data\", name);"));
        // the name is picked from a fixed set
        assertClean(servlet(PARAM
            + "    String name;\n"
            + "    switch (param) { case \"a\": name = \"a.txt\"; break; default: name = \"other.txt\"; }\n"
            + "    java.io.File f = new java.io.File(\"/var/data\", name);"));
        // a number
        assertClean(servlet(PARAM
            + "    int page = Integer.parseInt(param);\n"
            + "    java.io.File f = new java.io.File(\"/var/data/page-\" + page + \".html\");"));
    }

    @Test void path_BareParameter_IsNotASourceByDefault() {
        assertClean("class Store { java.io.File open(String name) { return new java.io.File(\"/data\", name); } }");
        assertClean("class Cli { public static void main(String[] args) throws Exception {\n"
            + "  new java.io.FileInputStream(args[0]).close(); } }");
    }

    // ---------- weak cryptography ----------

    @Test void crypto_WeakCiphersAndModes_AreFlagged() {
        for (String algorithm : List.of("DES", "DES/CBC/PKCS5Padding", "DESede/CBC/PKCS5Padding", "des/cbc/pkcs5padding",
                "RC4", "RC2/CBC/PKCS5Padding", "AES/ECB/PKCS5Padding", "AES")) {
            List<Finding> found = scan("class C { void run() throws Exception {\n"
                + "  javax.crypto.Cipher c = javax.crypto.Cipher.getInstance(\"" + algorithm + "\");\n} }");
            assertEquals(1, found.size(), algorithm);
            assertEquals("WEAK_CRYPTO", found.get(0).ruleName());
            assertEquals("HIGH", found.get(0).severity());
            assertEquals(2, found.get(0).lineNumber());
            assertTrue(found.get(0).message().contains("\"" + algorithm + "\""), found.get(0).message());
        }
    }

    @Test void crypto_StrongCiphers_AreNotFlagged() {
        for (String algorithm : List.of("AES/GCM/NoPadding", "AES/CBC/PKCS5Padding", "AES/CCM/NoPadding",
                "ChaCha20-Poly1305", "RSA/ECB/OAEPWithSHA-256AndMGF1Padding")) {
            assertClean("class C { void run() throws Exception {\n"
                + "  javax.crypto.Cipher c = javax.crypto.Cipher.getInstance(\"" + algorithm + "\");\n} }");
        }
        assertClean("class C { void run() throws Exception {\n"
            + "  javax.crypto.KeyGenerator k = javax.crypto.KeyGenerator.getInstance(\"AES\");\n} }");
    }

    @Test void crypto_AlgorithmHeldInAVariableOrConstant_IsFollowed() {
        assertFlagged("WEAK_CRYPTO", "import javax.crypto.Cipher;\n"
            + "class C { private static final String ALG = \"DES\";\n"
            + "  void run() throws Exception {\n"
            + "    String transformation = ALG + \"/CBC/PKCS5Padding\";\n"
            + "    Cipher c = Cipher.getInstance(transformation, \"SunJCE\");\n  } }");
        assertFlagged("WEAK_CRYPTO", "class C { void run() throws Exception {\n"
            + "  javax.crypto.SecretKey key = javax.crypto.KeyGenerator.getInstance(\"DES\").generateKey();\n} }");
    }

    @Test void crypto_AlgorithmNotKnownFromTheFile_IsNotFlagged() {
        assertClean("import javax.crypto.Cipher;\n"
            + "class C { void run(String algorithm) throws Exception { Cipher c = Cipher.getInstance(algorithm); }\n"
            + "  void other() throws Exception { Cipher c = Cipher.getInstance(Settings.cipher()); } }");
    }

    @Test void crypto_AlgorithmFromAPropertiesFile_UsesTheFileThenTheDefault() {
        String source = "class C { void run(java.util.Properties props) throws Exception {\n"
            + "  String algorithm = props.getProperty(\"cryptoAlg\", \"AES/ECB/PKCS5Padding\");\n"
            + "  javax.crypto.Cipher c = javax.crypto.Cipher.getInstance(algorithm);\n} }";
        // nothing known about the property: the default in the code is what runs
        List<Finding> byDefault = scan(source);
        assertEquals(1, byDefault.size());
        assertTrue(byDefault.get(0).message().contains("the default of property 'cryptoAlg'"), byDefault.get(0).message());
        // the project's properties file sets a strong algorithm
        assertTrue(scan(source, Rules.Options.defaults().withProperties(Map.of("cryptoAlg", "AES/GCM/NoPadding"))).isEmpty());
        // ... or a weak one, although the default is fine
        String strongDefault = source.replace("AES/ECB/PKCS5Padding", "AES/GCM/NoPadding");
        assertTrue(scan(strongDefault).isEmpty());
        List<Finding> fromFile = scan(strongDefault,
            Rules.Options.defaults().withProperties(Map.of("cryptoAlg", "DES/ECB/PKCS5Padding")));
        assertEquals(1, fromFile.size());
        assertTrue(fromFile.get(0).message().contains("property 'cryptoAlg' in a .properties file"), fromFile.get(0).message());
    }

    // ---------- optional rules ----------

    @Test void weakHash_IsOnlyReportedWhenOptionalRulesAreOn() {
        Rules.Options all = Rules.Options.defaults().withOptionalRules(true);
        for (String algorithm : List.of("MD5", "SHA1", "SHA-1", "sha-1", "MD2")) {
            String source = "class C { void run() throws Exception {\n"
                + "  java.security.MessageDigest md = java.security.MessageDigest.getInstance(\"" + algorithm + "\", \"SUN\");\n} }";
            assertTrue(scan(source).isEmpty(), "off by default");
            List<Finding> found = scan(source, all);
            assertEquals(1, found.size(), algorithm);
            assertEquals("WEAK_HASH", found.get(0).ruleName());
            assertEquals("MEDIUM", found.get(0).severity());
        }
        for (String algorithm : List.of("SHA-256", "sha-384", "SHA-512", "SHA3-256")) {
            assertTrue(scan("class C { void run() throws Exception {\n"
                + "  java.security.MessageDigest.getInstance(\"" + algorithm + "\");\n} }", all).isEmpty(), algorithm);
        }
    }

    @Test void weakRandom_IsOnlyReportedWhenOptionalRulesAreOn() {
        Rules.Options all = Rules.Options.defaults().withOptionalRules(true);
        String weak = "class C { String token() {\n"
            + "  int a = new java.util.Random().nextInt();\n"
            + "  double b = Math.random();\n"
            + "  return a + \":\" + b;\n} }";
        assertTrue(scan(weak).isEmpty(), "off by default");
        List<Finding> found = scan(weak, all);
        assertEquals(2, found.size());
        assertTrue(found.stream().allMatch(f -> f.ruleName().equals("WEAK_RANDOM")));
        assertTrue(scan("class C { byte[] token() throws Exception {\n"
            + "  byte[] bytes = new byte[16];\n"
            + "  java.util.Random r = java.security.SecureRandom.getInstance(\"SHA1PRNG\");\n"
            + "  new java.security.SecureRandom().nextBytes(bytes);\n"
            + "  return bytes;\n} }", all).isEmpty());
    }

    // ---------- the old rule, and robustness ----------

    @Test void legacySqlOption_RunsTheOldRuleInstead() {
        // a constant table name: the old rule flags any non-literal, the new one knows it is a constant
        String source = "import java.sql.*;\n"
            + "class Dao { static final String TABLE = \"users\";\n"
            + "  ResultSet all(Statement stmt) throws SQLException { return stmt.executeQuery(\"SELECT * FROM \" + TABLE); } }";
        assertTrue(scan(source).isEmpty());
        List<Finding> legacy = scan(source, Rules.Options.defaults().withLegacySql(true));
        assertEquals(1, legacy.size());
        assertEquals("SQL_INJECTION_RISK", legacy.get(0).ruleName());
        // and the old rule does not look at prepareStatement, the new one does
        String prepared = "import java.sql.*;\n"
            + "class Dao { PreparedStatement find(Connection c, String name) throws SQLException {\n"
            + "    return c.prepareStatement(\"SELECT * FROM t WHERE n='\" + name + \"'\"); } }";
        assertEquals(1, scan(prepared).size());
        assertTrue(scan(prepared, Rules.Options.defaults().withLegacySql(true)).isEmpty());
    }

    @Test void findingsFromAllRules_ComeBackTogether() {
        List<Finding> found = scan(servlet(PARAM
            + "    String apiKey = \"sk-live-123456\";\n"
            + "    statement.execute(\"DELETE FROM t WHERE id=\" + param);\n"
            + "    Runtime.getRuntime().exec(\"rm \" + param);\n"
            + "    new java.io.File(param).delete();\n"
            + "    javax.crypto.Cipher.getInstance(\"DES\");"));
        assertEquals(List.of("SQL_INJECTION_RISK", "COMMAND_INJECTION", "PATH_TRAVERSAL", "WEAK_CRYPTO", "HARDCODED_SECRET"),
            found.stream().map(Finding::ruleName).toList());
    }

    @Test void modernSyntax_IsHandled() {
        StaticJavaParser.getParserConfiguration()
            .setLanguageLevel(com.github.javaparser.ParserConfiguration.LanguageLevel.BLEEDING_EDGE);
        assertFlagged("SQL_INJECTION_RISK", servlet(PARAM
            + "    var bar = switch (request.getMethod()) {\n"
            + "      case \"GET\" -> \"fixed\";\n"
            + "      default -> { yield param; }\n"
            + "    };\n" + RUN));
        assertClean(servlet(PARAM
            + "    var bar = switch (request.getMethod()) { case \"GET\" -> \"a\"; default -> \"b\"; };\n" + RUN));
        assertFlagged("SQL_INJECTION_RISK", servlet(
              "    java.util.List.of(request.getParameterValues(\"id\")).forEach(id -> {\n"
            + "      try { statement.execute(\"DELETE FROM t WHERE id=\" + id); } catch (Exception e) { }\n"
            + "    });"));
    }

    @Test void aMethodTheAnalysisCannotFinish_IsSkippedNotFatal() {
        // a concatenation nested far deeper than the Java stack allows the analysis to walk
        CompilationUnit cu = StaticJavaParser.parse(
              "import java.sql.*;\n"
            + "class Big {\n"
            + "  void huge(Statement stmt, String name) throws SQLException { String s = \"\"; }\n"
            + "  ResultSet find(Statement stmt, String name) throws SQLException {\n"
            + "    return stmt.executeQuery(\"SELECT * FROM t WHERE n='\" + name + \"'\");\n"
            + "  }\n"
            + "}\n");
        Expression deep = new StringLiteralExpr("x");
        for (int i = 0; i < 200_000; i++) deep = new BinaryExpr(deep, new NameExpr("name"), BinaryExpr.Operator.PLUS);
        cu.findAll(VariableDeclarationExpr.class).get(0).getVariable(0).setInitializer(deep);

        Rules.Outcome outcome = Rules.scan(cu, Rules.Options.defaults());
        assertTrue(outcome.skippedMethods() >= 1, "the huge method is counted as skipped");
        assertTrue(outcome.findings().stream().anyMatch(f -> f.ruleName().equals("SQL_INJECTION_RISK")
            && f.lineNumber() == 5), "the other method is still analysed");
    }

    @Test void fixHints_ExistForEveryRule() {
        for (String rule : Rules.DEFAULT) assertFalse(Rules.fixHint(rule).isEmpty(), rule);
        for (String rule : Rules.OPTIONAL) assertFalse(Rules.fixHint(rule).isEmpty(), rule);
        String prompt = com.reviewer.engine.LlmClient.fixPrompt("COMMAND_INJECTION", "Runtime.getRuntime().exec(cmd)");
        assertTrue(prompt.contains("Issue: COMMAND_INJECTION"));
        assertTrue(prompt.contains(Rules.fixHint("COMMAND_INJECTION")));
    }
}
