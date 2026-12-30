package com.reviewer.analysis;

import com.reviewer.engine.SourceParser;
import com.reviewer.model.Finding;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** Semantics of the flow-sensitive analyzer, written as small legitimate and unsafe Java programs. */
class SqlFlowAnalyzerTest {
    private static List<Finding> analyze(String body) {
        var unit = SourceParser.parse("""
            import java.sql.*; import java.util.*; import java.io.*;
            import javax.servlet.http.HttpServletRequest;
            class T {
              static final Set<String> COLUMNS = Set.of("name", "age");
              enum Order { ASC, DESC }
              record Query(String text) {}
              void run(HttpServletRequest req, Connection db, Statement st, int n) throws Exception {
                String in = req.getParameter("v");
                %s
              }
              static String pass(String s) { return s; }
              static String fixed(String s) { return "name"; }
            }
            """.formatted(body));
        return new SqlFlowAnalyzer(unit, null).analyze();
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "PreparedStatement p = db.prepareStatement(\"SELECT * FROM t WHERE a=?\"); p.setString(1, in); p.executeQuery();",
        "st.executeQuery(\"SELECT \" + Integer.parseInt(in));",
        "long id = Long.parseLong(in); st.executeQuery(\"SELECT \" + id);",
        "st.executeQuery(\"SELECT \" + n);",
        "String q = in; q = \"SELECT 1\"; st.executeQuery(q);",
        "String q; if (1 > 2) q = in; else q = \"a\"; st.executeQuery(\"SELECT \" + q);",
        "String q = 7 > 3 ? \"a\" : in; st.executeQuery(\"SELECT \" + q);",
        "String q; switch (\"ABC\".charAt(1)) { case 'B': q = \"b\"; break; default: q = in; } st.executeQuery(\"SELECT \" + q);",
        "String q = switch (in) { case \"a\" -> \"name\"; default -> \"age\"; }; st.executeQuery(\"SELECT \" + q);",
        "List<String> l = new ArrayList<>(); l.add(in); l.add(\"a\"); l.remove(0); st.executeQuery(\"SELECT \" + l.get(0));",
        "Map<String,String> m = new HashMap<>(); m.put(\"x\", in); m.put(\"y\", \"a\"); st.executeQuery(\"SELECT \" + m.get(\"y\"));",
        "StringBuilder b = new StringBuilder(\"SELECT \"); b.append(\"a\"); st.executeQuery(b.toString());",
        "st.executeQuery(\"SELECT \" + fixed(in));",
        "st.executeQuery(\"SELECT * ORDER BY x \" + Order.valueOf(in));",
        "st.executeQuery(\"SELECT \" + new Query(\"a\").text());",
        "StringBuilder b = new StringBuilder(\"SELECT 1\"); System.out.println(b); st.executeQuery(b.toString());",
        "String q; while (true) { q = \"a\"; break; } st.executeQuery(\"SELECT \" + q);",
        "String q; for (;;) { q = \"a\"; break; } st.executeQuery(\"SELECT \" + q);"
    })
    void safePatternsAreNotReported(String body) {
        assertEquals(List.of(), analyze(body));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "st.executeQuery(\"SELECT \" + in);",
        "db.prepareStatement(\"SELECT \" + in + \" WHERE a=?\");",
        "String q = \"SELECT \"; q += in; st.execute(q);",
        "StringBuilder b = new StringBuilder(\"SELECT \"); b.append(in); st.executeQuery(b.toString());",
        "st.executeQuery(String.format(\"SELECT %s\", in));",
        "st.executeQuery(\"SELECT \".concat(in));",
        "st.executeQuery(String.join(\",\", \"SELECT\", in));",
        "String[] a = {\"x\", in}; st.executeQuery(\"SELECT \" + a[1]);",
        "List<String> l = new ArrayList<>(); l.add(\"a\"); l.add(in); for (String s : l) st.addBatch(\"SELECT \" + s);",
        "Map<String,String> m = new HashMap<>(); m.put(\"x\", in); st.executeQuery(\"SELECT \" + m.get(\"x\"));",
        "String q = \"a\"; for (int i = 0; i < n; i++) { q = in; } st.executeQuery(\"SELECT \" + q);",
        "String q = \"a\"; try { q = in; } catch (Exception e) {} st.executeQuery(\"SELECT \" + q);",
        "st.executeQuery(\"SELECT \" + pass(pass(in)));",
        "st.executeQuery(\"SELECT \" + new Query(in).text());",
        "Runnable r = () -> { try { st.executeQuery(\"SELECT \" + in); } catch (Exception e) {} };",
        "Object o = new Object() { void x() throws Exception { st.executeQuery(\"SELECT \" + in); } };",
        "BufferedReader r = new BufferedReader(new InputStreamReader(System.in)); st.executeQuery(\"SELECT \" + r.readLine());",
        "st.executeQuery(\"SELECT \" + System.getenv(\"V\"));",
        "st.executeQuery(\"SELECT \" + in.trim().toLowerCase().substring(1));",
        "Properties p = new Properties(); p.load(new FileInputStream(\"c\")); st.executeQuery(\"SELECT \" + p.getProperty(\"d\"));",
        "Map<String,String> m = new HashMap<>(); m.putAll(Map.of(\"x\", in)); st.executeQuery(\"SELECT \" + m.get(\"x\"));",
        "Map<String,String> m = new HashMap<>(); m.merge(\"x\", in, String::concat); st.executeQuery(\"SELECT \" + m.get(\"x\"));",
        "String q = in; while (true) { if (n > 0) break; q = \"a\"; break; } st.executeQuery(\"SELECT \" + q);",
        "StringBuilder b = new StringBuilder(); Ext.fill(b, in); st.executeQuery(b.toString());",
        "StringBuilder b = new StringBuilder(); Ext.load(b); st.executeQuery(\"SELECT \" + b);",
        "List<String> l = new ArrayList<>(); Collections.addAll(l, in); st.executeQuery(\"SELECT \" + l.get(0));",
        "String[] x = {\"a\"}; Arrays.fill(x, in); st.executeQuery(\"SELECT \" + x[0]);",
        "StringBuilder b = new StringBuilder(); new PrintWriter(new Sink(b)).print(in); st.executeQuery(\"SELECT \" + b);",
        "char[] c = new char[9]; in.getChars(0, 9, c, 0); st.executeQuery(\"SELECT \" + new String(c));",
        "byte[] c = new byte[9]; req.getInputStream().read(c); st.executeQuery(\"SELECT \" + new String(c));"
    })
    void unsafeFlowsAreReported(String body) {
        assertEquals(1, analyze(body).size());
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "if (!COLUMNS.contains(in)) throw new IllegalArgumentException(); st.executeQuery(\"SELECT \" + in); | 0",
        "if (COLUMNS.contains(in)) st.executeQuery(\"SELECT \" + in); | 0",
        "if (COLUMNS.contains(in)) {} st.executeQuery(\"SELECT \" + in); | 1",
        "if (!in.matches(\"[0-9]+\")) return; st.executeQuery(\"SELECT \" + in); | 0",
        "if (!in.matches(\".*\")) return; st.executeQuery(\"SELECT \" + in); | 1"
    })
    void onlyProvableValidationGuardsSuppressLeads(String body, int expected) {
        assertEquals(expected, analyze(body).size());
    }
}
