import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class InvoiceDao {
    public ResultSet load(Statement stmt, String invoiceId) throws SQLException {
        String sql = "SELECT * FROM invoices WHERE id = " + invoiceId;
        return stmt.executeQuery(sql);
    }
}
