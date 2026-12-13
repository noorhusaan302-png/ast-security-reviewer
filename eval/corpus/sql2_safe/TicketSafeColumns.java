import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Set;

public class TicketSafeColumns {
    private static final Set<String> ALLOWED = Set.of("subject", "priority", "id");

    public ResultSet sortedBy(Statement stmt, String column) throws SQLException {
        if (!ALLOWED.contains(column)) {
            throw new IllegalArgumentException("Unknown column");
        }
        return stmt.executeQuery("SELECT * FROM support_tickets ORDER BY " + column);
    }
}
