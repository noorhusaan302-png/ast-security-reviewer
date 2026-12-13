import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class ParcelAnyMatch {
    public boolean anyMatch(Statement stmt, String[] values) throws SQLException {
        String sql = "SELECT 1 FROM parcels WHERE 1 = 0";
        for (String value : values) {
            sql += " OR tracking_code = '" + value + "'";
        }
        ResultSet rs = stmt.executeQuery(sql);
        return rs.next();
    }
}
