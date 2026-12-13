import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class PaymentLookup {
    public ResultSet lookup(Statement stmt, String reference) throws SQLException {
        return stmt.executeQuery("SELECT * FROM payments WHERE reference = " + quote(reference));
    }

    private static String quote(String value) {
        return "'" + value + "'";
    }
}
