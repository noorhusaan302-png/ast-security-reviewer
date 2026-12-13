import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class CourseFinder {
    private final Statement stmt;

    public CourseFinder(Statement stmt) {
        this.stmt = stmt;
    }

    public ResultSet findByCourse(String title) throws SQLException {
        return stmt.executeQuery("SELECT * FROM courses WHERE title = '" + title + "'");
    }

    public int countAll() throws SQLException {
        ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM courses");
        return rs.next() ? rs.getInt(1) : 0;
    }

    public int clamp(int value, int max) {
        return Math.max(0, Math.min(value, max));
    }
}
