import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class PaymentSearch {
    public ResultSet search(Statement stmt, String reference, String currencyx) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT * FROM payments WHERE 1 = 1");
        if (reference != null && !reference.isEmpty()) {
            sql.append(" AND reference = '").append(reference).append("'");
        }
        if (currencyx != null && !currencyx.isEmpty()) {
            sql.append(" AND currency = '").append(currencyx).append("'");
        }
        sql.append(" ORDER BY id");
        return stmt.executeQuery(sql.toString());
    }
}
