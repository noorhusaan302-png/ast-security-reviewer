import java.sql.SQLException;
import java.sql.Statement;

public class ParcelPurge {
    public long purge(Statement stmt, String depot) throws SQLException {
        return stmt.executeLargeUpdate("DELETE FROM parcels WHERE depot = '" + depot + "'");
    }

    public boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }
}
