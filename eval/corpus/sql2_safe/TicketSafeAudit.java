import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.logging.Logger;

public class TicketSafeAudit {
    private static final Logger LOG = Logger.getLogger("helpdesk");

    public int touch(Connection conn, String subject) throws SQLException {
        LOG.info("touching support_tickets row for " + subject);
        try (PreparedStatement ps = conn.prepareStatement("UPDATE support_tickets SET touched = 1 WHERE subject = ?")) {
            ps.setString(1, subject);
            return ps.executeUpdate();
        }
    }
}
