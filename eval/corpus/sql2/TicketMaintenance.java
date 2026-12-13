import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

public class TicketMaintenance {
    private final Connection conn;

    public TicketMaintenance(Connection conn) {
        this.conn = conn;
    }

    public void clear(String tableName) throws SQLException {
        try (Statement stmt = conn.createStatement()) {
            stmt.execute("TRUNCATE TABLE " + tableName);
        }
    }

    public String label(String value) {
        return value == null ? "n/a" : value.trim();
    }
}
