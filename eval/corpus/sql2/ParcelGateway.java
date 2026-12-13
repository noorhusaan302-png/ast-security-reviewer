import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class ParcelGateway {
    public ResultSet byValue(Statement stmt, String trackingCode) throws SQLException {
        return run(stmt, "SELECT * FROM parcels WHERE tracking_code = '" + trackingCode + "'");
    }

    public ResultSet all(Statement stmt) throws SQLException {
        return run(stmt, "SELECT * FROM parcels");
    }

    private ResultSet run(Statement stmt, String sql) throws SQLException {
        return stmt.executeQuery(sql);
    }
}
