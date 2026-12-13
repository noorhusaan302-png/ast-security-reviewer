import java.sql.SQLException;
import java.sql.Statement;

public class CourseUpdater {
    public int rename(Statement stmt, String oldValue, String newValue) throws SQLException {
        String sql = String.format("UPDATE courses SET title = '%s' WHERE title = '%s'", newValue, oldValue);
        return stmt.executeUpdate(sql);
    }

    public boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }
}
