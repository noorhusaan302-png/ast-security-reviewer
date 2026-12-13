import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class OrderReport {
    public int countForCustomer(Statement stmt, String customerId) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT COUNT(*) FROM orders WHERE customer_id = '");
        sql.append(customerId);
        sql.append("'");
        ResultSet rs = stmt.executeQuery(sql.toString());
        return rs.next() ? rs.getInt(1) : 0;
    }
}
