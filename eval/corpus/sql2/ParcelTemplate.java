import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class ParcelTemplate {
    private static final String TEMPLATE = "SELECT * FROM parcels WHERE tracking_code = '{value}'";

    public ResultSet find(Statement stmt, String trackingCode) throws SQLException {
        String sql = TEMPLATE.replace("{value}", trackingCode);
        return stmt.executeQuery(sql);
    }
}
