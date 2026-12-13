import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class PaymentTemplate {
    private static final String TEMPLATE = "SELECT * FROM payments WHERE reference = '{value}'";

    public ResultSet find(Statement stmt, String reference) throws SQLException {
        String sql = TEMPLATE.replace("{value}", reference);
        return stmt.executeQuery(sql);
    }
}
