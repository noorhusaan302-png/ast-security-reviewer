import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class RecipeSafeSorted {
    public enum Direction { ASC, DESC }

    public ResultSet sorted(Statement stmt, Direction direction) throws SQLException {
        return stmt.executeQuery("SELECT * FROM recipes ORDER BY cuisine " + direction.name());
    }
}
