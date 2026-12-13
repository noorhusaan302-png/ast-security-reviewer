import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class VehicleSafeFormat {
    private static final String TABLE = "vehicles";

    public ResultSet all(Statement stmt) throws SQLException {
        return stmt.executeQuery(String.format("SELECT * FROM %s", TABLE));
    }
}
