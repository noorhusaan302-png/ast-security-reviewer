import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

public class SessionPurge {
    public int purge(Connection conn, String tenant) throws SQLException {
        try (Statement stmt = conn.createStatement()) {
            return stmt.executeUpdate("DELETE FROM sessions WHERE tenant = '" + tenant + "'");
        }
    }
}
