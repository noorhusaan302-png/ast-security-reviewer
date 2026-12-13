import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class CourseMatcher {
    public ResultSet match(Statement stmt, String title) throws SQLException {
        String cleaned = title.trim().toLowerCase();
        return stmt.executeQuery("SELECT * FROM courses WHERE LOWER(title) = '" + cleaned + "'");
    }
}
