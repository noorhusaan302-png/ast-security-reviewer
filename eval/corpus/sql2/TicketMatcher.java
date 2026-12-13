import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class TicketMatcher {
    public ResultSet match(Statement stmt, String subject) throws SQLException {
        String cleaned = subject.trim().toLowerCase();
        return stmt.executeQuery("SELECT * FROM support_tickets WHERE LOWER(subject) = '" + cleaned + "'");
    }
}
