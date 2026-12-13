import java.sql.SQLException;
import java.sql.Statement;

public class BookingUpdater {
    public int rename(Statement stmt, String oldValue, String newValue) throws SQLException {
        String sql = String.format("UPDATE bookings SET guest_name = '%s' WHERE guest_name = '%s'", newValue, oldValue);
        return stmt.executeUpdate(sql);
    }

    public int clamp(int value, int max) {
        return Math.max(0, Math.min(value, max));
    }
}
