import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

public class BookingMaintenance {
    private final Connection conn;

    public BookingMaintenance(Connection conn) {
        this.conn = conn;
    }

    public void clear(String tableName) throws SQLException {
        try (Statement stmt = conn.createStatement()) {
            stmt.execute("TRUNCATE TABLE " + tableName);
        }
    }

    public int clamp(int value, int max) {
        return Math.max(0, Math.min(value, max));
    }
}
