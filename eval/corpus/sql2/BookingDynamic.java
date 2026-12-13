import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.function.Function;

public class BookingDynamic {
    private final Function<String, String> byValue = v -> "SELECT * FROM bookings WHERE guest_name = '" + v + "'";

    public ResultSet find(Statement stmt, String guestName) throws SQLException {
        return stmt.executeQuery(byValue.apply(guestName));
    }
}
