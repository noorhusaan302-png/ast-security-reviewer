import java.sql.SQLException;
import java.sql.Statement;

public class TicketUpdater {
    public int rename(Statement stmt, String oldValue, String newValue) throws SQLException {
        String sql = String.format("UPDATE support_tickets SET subject = '%s' WHERE subject = '%s'", newValue, oldValue);
        return stmt.executeUpdate(sql);
    }

    public String label(String value) {
        return value == null ? "n/a" : value.trim();
    }
}
