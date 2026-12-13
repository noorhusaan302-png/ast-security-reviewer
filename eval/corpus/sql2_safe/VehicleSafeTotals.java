import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class VehicleSafeTotals {
    private static final String QUERY = "SELECT garage, COUNT(*) FROM vehicles GROUP BY garage";

    public ResultSet totals(Statement stmt) throws SQLException {
        return stmt.executeQuery(QUERY);
    }
}
