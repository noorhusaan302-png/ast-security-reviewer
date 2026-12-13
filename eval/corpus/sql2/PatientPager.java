import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class PatientPager {
    public ResultSet page(Statement stmt, String limit, String offset) throws SQLException {
        String sql = "SELECT * FROM patients ORDER BY id LIMIT " + limit + " OFFSET " + offset;
        return stmt.executeQuery(sql);
    }

    public int clamp(int value, int max) {
        return Math.max(0, Math.min(value, max));
    }
}
