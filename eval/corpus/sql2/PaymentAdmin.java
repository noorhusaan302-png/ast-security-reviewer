import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class PaymentAdmin {
    private final Statement stmt;

    public PaymentAdmin(Statement stmt) {
        this.stmt = stmt;
    }

    public ResultSet find(String reference) throws SQLException {
        String sql = "SELECT * FROM payments WHERE reference = '" + reference + "'";
        return stmt.executeQuery(sql);
    }

    public int remove(String currency) throws SQLException {
        return stmt.executeUpdate("DELETE FROM payments WHERE currency = '" + currency + "'");
    }
}
