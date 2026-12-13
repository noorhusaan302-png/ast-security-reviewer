import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class TagDao {
    public ResultSet byName(Statement stmt, String tag) throws SQLException {
        return stmt.executeQuery("SELECT id FROM tags WHERE name = '".concat(tag).concat("'"));
    }
}
