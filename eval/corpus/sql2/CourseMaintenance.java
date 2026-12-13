import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

public class CourseMaintenance {
    private final Connection conn;

    public CourseMaintenance(Connection conn) {
        this.conn = conn;
    }

    public void clear(String tableName) throws SQLException {
        try (Statement stmt = conn.createStatement()) {
            stmt.execute("TRUNCATE TABLE " + tableName);
        }
    }

    public boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }
}
