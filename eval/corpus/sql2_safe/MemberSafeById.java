import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class MemberSafeById {
    public ResultSet byId(Statement stmt, long id, int limit) throws SQLException {
        String sql = "SELECT * FROM members WHERE id = " + id + " LIMIT " + limit;
        return stmt.executeQuery(sql);
    }

    public boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }
}
