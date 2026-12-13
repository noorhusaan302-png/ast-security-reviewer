import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class MemberSafeTotals {
    private static final String QUERY = "SELECT plan, COUNT(*) FROM members GROUP BY plan";

    public ResultSet totals(Statement stmt) throws SQLException {
        return stmt.executeQuery(QUERY);
    }
}
