import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class BookingSafeCatalog {
    private static final String TABLE = "bookings";
    private static final String COLUMN = "guest_name";

    public ResultSet all(Statement stmt) throws SQLException {
        return stmt.executeQuery("SELECT " + COLUMN + " FROM " + TABLE + " ORDER BY " + COLUMN);
    }
}
