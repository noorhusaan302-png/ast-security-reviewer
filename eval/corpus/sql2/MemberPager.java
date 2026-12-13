import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class MemberPager {
    public ResultSet page(Statement stmt, String limit, String offset) throws SQLException {
        String sql = "SELECT * FROM members ORDER BY id LIMIT " + limit + " OFFSET " + offset;
        return stmt.executeQuery(sql);
    }

    public String label(String value) {
        return value == null ? "n/a" : value.trim();
    }
}
