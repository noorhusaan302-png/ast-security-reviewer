import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class TicketFinder {
    private final Statement stmt;

    public TicketFinder(Statement stmt) {
        this.stmt = stmt;
    }

    public ResultSet findByTicket(String subject) throws SQLException {
        return stmt.executeQuery("SELECT * FROM support_tickets WHERE subject = '" + subject + "'");
    }

    public int countAll() throws SQLException {
        ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM support_tickets");
        return rs.next() ? rs.getInt(1) : 0;
    }

    public boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }
}
