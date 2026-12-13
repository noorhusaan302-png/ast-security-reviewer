import java.sql.SQLException;
import java.sql.Statement;

public class TicketResetter {
    public int reset(Statement stmt, String column, int id) throws SQLException {
        String sql = "UPDATE support_tickets SET " + column + " = NULL WHERE id = " + id;
        return stmt.executeUpdate(sql);
    }
}
