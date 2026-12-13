import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.stream.Collectors;

public class BookingBulk {
    public ResultSet load(Statement stmt, List<String> values) throws SQLException {
        String joined = values.stream().map(v -> "'" + v + "'").collect(Collectors.joining(", "));
        return stmt.executeQuery("SELECT * FROM bookings WHERE guest_name IN (" + joined + ")");
    }
}
