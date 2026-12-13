import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class LeaderboardDao {
    public ResultSet top(Statement stmt, String sortColumn) throws SQLException {
        return stmt.executeQuery(
            "SELECT player, score FROM leaderboard ORDER BY " + sortColumn + " DESC LIMIT 10");
    }
}
