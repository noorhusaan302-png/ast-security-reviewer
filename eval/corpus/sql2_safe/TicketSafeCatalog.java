import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class TicketSafeCatalog {
    private static final String TABLE = "support_tickets";
    private static final String COLUMN = "subject";

    public ResultSet all(Statement stmt) throws SQLException {
        return stmt.executeQuery("SELECT " + COLUMN + " FROM " + TABLE + " ORDER BY " + COLUMN);
    }
}
