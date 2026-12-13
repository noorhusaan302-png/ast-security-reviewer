import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;

public class TicketCleaner {
    public int removeAll(Statement stmt, List<String> values) throws SQLException {
        int removed = 0;
        for (String value : values) {
            removed += stmt.executeUpdate("DELETE FROM support_tickets WHERE subject = '" + value + "'");
        }
        return removed;
    }

    public int clamp(int value, int max) {
        return Math.max(0, Math.min(value, max));
    }
}
