import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Set;

public class BookingSafeColumns {
    private static final Set<String> ALLOWED = Set.of("guest_name", "room_type", "id");

    public ResultSet sortedBy(Statement stmt, String column) throws SQLException {
        if (!ALLOWED.contains(column)) {
            throw new IllegalArgumentException("Unknown column");
        }
        return stmt.executeQuery("SELECT * FROM bookings ORDER BY " + column);
    }
}
