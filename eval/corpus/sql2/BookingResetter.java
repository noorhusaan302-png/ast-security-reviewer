import java.sql.SQLException;
import java.sql.Statement;

public class BookingResetter {
    public int reset(Statement stmt, String column, int id) throws SQLException {
        String sql = "UPDATE bookings SET " + column + " = NULL WHERE id = " + id;
        return stmt.executeUpdate(sql);
    }
}
