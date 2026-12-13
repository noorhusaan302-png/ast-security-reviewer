import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;

public class CourseCleaner {
    public int removeAll(Statement stmt, List<String> values) throws SQLException {
        int removed = 0;
        for (String value : values) {
            removed += stmt.executeUpdate("DELETE FROM courses WHERE title = '" + value + "'");
        }
        return removed;
    }

    public String label(String value) {
        return value == null ? "n/a" : value.trim();
    }
}
