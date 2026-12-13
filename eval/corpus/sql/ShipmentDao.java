import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class ShipmentDao {
    public ResultSet track(Statement stmt, String trackingCode) throws SQLException {
        return stmt.executeQuery(buildQuery(trackingCode));
    }

    private String buildQuery(String trackingCode) {
        return "SELECT status FROM shipments WHERE tracking_code = '" + trackingCode + "'";
    }
}
