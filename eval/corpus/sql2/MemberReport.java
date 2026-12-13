import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class MemberReport {
    public ResultSet report(Statement stmt, String plan) throws SQLException {
        String base = "SELECT email, plan FROM members WHERE plan = '" + plan + "'";
        String sql = base + " ORDER BY email";
        return stmt.executeQuery(sql);
    }
}
