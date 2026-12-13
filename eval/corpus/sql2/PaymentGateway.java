import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class PaymentGateway {
    public ResultSet byValue(Statement stmt, String reference) throws SQLException {
        return run(stmt, "SELECT * FROM payments WHERE reference = '" + reference + "'");
    }

    public ResultSet all(Statement stmt) throws SQLException {
        return run(stmt, "SELECT * FROM payments");
    }

    private ResultSet run(Statement stmt, String sql) throws SQLException {
        return stmt.executeQuery(sql);
    }
}
