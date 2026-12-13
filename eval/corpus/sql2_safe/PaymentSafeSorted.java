import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class PaymentSafeSorted {
    public enum Direction { ASC, DESC }

    public ResultSet sorted(Statement stmt, Direction direction) throws SQLException {
        return stmt.executeQuery("SELECT * FROM payments ORDER BY reference " + direction.name());
    }
}
