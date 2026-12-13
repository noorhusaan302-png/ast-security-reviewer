import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;

public class BulkRoleUpdater {
    public int[] promote(Statement stmt, List<String> usernames) throws SQLException {
        for (String name : usernames) {
            stmt.addBatch("UPDATE users SET role = 'admin' WHERE username = '" + name + "'");
        }
        return stmt.executeBatch();
    }
}
