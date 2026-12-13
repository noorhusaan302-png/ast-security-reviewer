import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class CountryDao {
    private static final String TABLE = "countries";

    public ResultSet all(Statement stmt) throws SQLException {
        return stmt.executeQuery("SELECT code, name FROM " + TABLE + " ORDER BY name");
    }
}
