import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class BookingMatcher {
    public ResultSet match(Statement stmt, String guestName) throws SQLException {
        String cleaned = guestName.trim().toLowerCase();
        return stmt.executeQuery("SELECT * FROM bookings WHERE LOWER(guest_name) = '" + cleaned + "'");
    }
}
