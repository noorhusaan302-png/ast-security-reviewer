import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class VehiclePager {
    public ResultSet page(Statement stmt, String limit, String offset) throws SQLException {
        String sql = "SELECT * FROM vehicles ORDER BY id LIMIT " + limit + " OFFSET " + offset;
        return stmt.executeQuery(sql);
    }

    public boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }
}
