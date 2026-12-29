package com.reviewer.analysis;

import com.reviewer.engine.SourceParser;
import com.reviewer.model.Finding;
import com.reviewer.service.ReviewService;
import com.reviewer.visitors.FlowSqlVisitor;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.ArrayList;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/** Hostile but size-limited input must finish, and must say so when it was not fully analyzed. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ResourceBoundTest {
    private static String wrap(String body) {
        return "class T { void q(java.sql.Statement s, String id, int n) throws Exception { " + body + " } }";
    }

    @Test void deeplyNestedLoopsStayBoundedAndKeepTheSink() {
        String source = wrap("String q = \"\"; " + "while (n > 0) { ".repeat(40)
            + "q += id; s.execute(q); " + "}".repeat(40));
        // the project-scan analyzer must say that its bound was hit; the service rules must keep the sink
        var flow = new FlowSqlVisitor();
        var findings = new ArrayList<Finding>();
        SourceParser.parse(source).accept(flow, findings);
        assertEquals(1, findings.size());
        assertFalse(flow.incomplete().isEmpty());
        assertEquals(1, new ReviewService().review(source).results().size());
    }

    @Test void manyBranchesAndVariablesStayBounded() {
        var body = new StringBuilder("String q = \"\"; ");
        for (int i = 0; i < 4000; i++) body.append("String v").append(i).append(" = id; if (n > ").append(i)
            .append(") q += v").append(i).append("; ");
        var review = new ReviewService().review(wrap(body.append("s.execute(q);").toString()));
        assertEquals(1, review.results().size());
    }

    @Test void pathologicalExpressionDepthIsRejectedRatherThanCrashing() {
        var service = new ReviewService();
        try {
            service.review(wrap("s.execute(\"a\"" + " + id".repeat(100_000) + ");"));
        } catch (IllegalArgumentException rejected) {
            assertNotNull(rejected.getMessage());
        }
    }
}
