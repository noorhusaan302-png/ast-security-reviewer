import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Set;

public class CourseSafeColumns {
    private static final Set<String> ALLOWED = Set.of("title", "department", "id");

    public ResultSet sortedBy(Statement stmt, String column) throws SQLException {
        if (!ALLOWED.contains(column)) {
            throw new IllegalArgumentException("Unknown column");
        }
        return stmt.executeQuery("SELECT * FROM courses ORDER BY " + column);
    }
}
