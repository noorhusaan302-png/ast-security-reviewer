import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class PaymentAnyMatch {
    public boolean anyMatch(Statement stmt, String[] values) throws SQLException {
        String sql = "SELECT 1 FROM payments WHERE 1 = 0";
        for (String value : values) {
            sql += " OR reference = '" + value + "'";
        }
        ResultSet rs = stmt.executeQuery(sql);
        return rs.next();
    }
}
