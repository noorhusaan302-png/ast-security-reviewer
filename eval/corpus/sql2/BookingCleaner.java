import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;

public class BookingCleaner {
    public int removeAll(Statement stmt, List<String> values) throws SQLException {
        int removed = 0;
        for (String value : values) {
            removed += stmt.executeUpdate("DELETE FROM bookings WHERE guest_name = '" + value + "'");
        }
        return removed;
    }

    public boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }
}
