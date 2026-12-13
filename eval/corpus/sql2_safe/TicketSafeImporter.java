import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.List;

public class TicketSafeImporter {
    public int[] importAll(Connection conn, List<String> values) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("INSERT INTO support_tickets (subject) VALUES (?)")) {
            for (String value : values) {
                ps.setString(1, value);
                ps.addBatch();
            }
            return ps.executeBatch();
        }
    }
}
