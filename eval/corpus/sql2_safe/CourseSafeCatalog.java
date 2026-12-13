import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class CourseSafeCatalog {
    private static final String TABLE = "courses";
    private static final String COLUMN = "title";

    public ResultSet all(Statement stmt) throws SQLException {
        return stmt.executeQuery("SELECT " + COLUMN + " FROM " + TABLE + " ORDER BY " + COLUMN);
    }
}
