import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class BookingFinder {
    private final Statement stmt;

    public BookingFinder(Statement stmt) {
        this.stmt = stmt;
    }

    public ResultSet findByBooking(String guestName) throws SQLException {
        return stmt.executeQuery("SELECT * FROM bookings WHERE guest_name = '" + guestName + "'");
    }

    public int countAll() throws SQLException {
        ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM bookings");
        return rs.next() ? rs.getInt(1) : 0;
    }

    public String label(String value) {
        return value == null ? "n/a" : value.trim();
    }
}
