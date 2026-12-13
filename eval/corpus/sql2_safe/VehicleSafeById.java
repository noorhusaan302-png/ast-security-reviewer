import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class VehicleSafeById {
    public ResultSet byId(Statement stmt, long id, int limit) throws SQLException {
        String sql = "SELECT * FROM vehicles WHERE id = " + id + " LIMIT " + limit;
        return stmt.executeQuery(sql);
    }

    public int clamp(int value, int max) {
        return Math.max(0, Math.min(value, max));
    }
}
