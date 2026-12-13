import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class PaymentSafeToggle {
    public ResultSet list(Statement stmt, boolean activeOnly) throws SQLException {
        return stmt.executeQuery(activeOnly
            ? "SELECT * FROM payments WHERE active = 1"
            : "SELECT * FROM payments");
    }
}
