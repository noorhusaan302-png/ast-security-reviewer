import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.logging.Logger;

public class BookingSafeAudit {
    private static final Logger LOG = Logger.getLogger("hotel");

    public int touch(Connection conn, String guestName) throws SQLException {
        LOG.info("touching bookings row for " + guestName);
        try (PreparedStatement ps = conn.prepareStatement("UPDATE bookings SET touched = 1 WHERE guest_name = ?")) {
            ps.setString(1, guestName);
            return ps.executeUpdate();
        }
    }
}
