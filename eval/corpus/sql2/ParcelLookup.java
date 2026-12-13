import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class ParcelLookup {
    public ResultSet lookup(Statement stmt, String trackingCode) throws SQLException {
        return stmt.executeQuery("SELECT * FROM parcels WHERE tracking_code = " + quote(trackingCode));
    }

    private static String quote(String value) {
        return "'" + value + "'";
    }
}
