import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class StatsDao {
    public int userCount(Statement stmt) throws SQLException {
        String sql = "SELECT COUNT(*) FROM users";
        ResultSet rs = stmt.executeQuery(sql);
        return rs.next() ? rs.getInt(1) : 0;
    }
}
