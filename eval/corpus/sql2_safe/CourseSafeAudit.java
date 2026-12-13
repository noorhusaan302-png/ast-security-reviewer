import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.logging.Logger;

public class CourseSafeAudit {
    private static final Logger LOG = Logger.getLogger("campus");

    public int touch(Connection conn, String title) throws SQLException {
        LOG.info("touching courses row for " + title);
        try (PreparedStatement ps = conn.prepareStatement("UPDATE courses SET touched = 1 WHERE title = ?")) {
            ps.setString(1, title);
            return ps.executeUpdate();
        }
    }
}
