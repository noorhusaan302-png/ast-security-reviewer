import java.sql.SQLException;
import java.sql.Statement;

public class PaymentPurge {
    public long purge(Statement stmt, String currency) throws SQLException {
        return stmt.executeLargeUpdate("DELETE FROM payments WHERE currency = '" + currency + "'");
    }

    public int clamp(int value, int max) {
        return Math.max(0, Math.min(value, max));
    }
}
