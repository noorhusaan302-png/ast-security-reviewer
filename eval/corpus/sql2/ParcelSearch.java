import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class ParcelSearch {
    public ResultSet search(Statement stmt, String trackingCode, String depotx) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT * FROM parcels WHERE 1 = 1");
        if (trackingCode != null && !trackingCode.isEmpty()) {
            sql.append(" AND tracking_code = '").append(trackingCode).append("'");
        }
        if (depotx != null && !depotx.isEmpty()) {
            sql.append(" AND depot = '").append(depotx).append("'");
        }
        sql.append(" ORDER BY id");
        return stmt.executeQuery(sql.toString());
    }
}
