import java.sql.SQLException;
import java.sql.Statement;

public class CourseResetter {
    public int reset(Statement stmt, String column, int id) throws SQLException {
        String sql = "UPDATE courses SET " + column + " = NULL WHERE id = " + id;
        return stmt.executeUpdate(sql);
    }
}
