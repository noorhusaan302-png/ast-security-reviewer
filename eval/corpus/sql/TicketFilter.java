import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class TicketFilter {
    public ResultSet find(Statement stmt, String status, String assignee) throws SQLException {
        String sql = "SELECT * FROM tickets WHERE 1 = 1";
        if (status != null) {
            sql += " AND status = '" + status + "'";
        }
        if (assignee != null) {
            sql += " AND assignee = '" + assignee + "'";
        }
        return stmt.executeQuery(sql);
    }
}
