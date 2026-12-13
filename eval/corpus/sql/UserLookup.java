import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class UserLookup {
    public boolean exists(Statement stmt, String username) throws SQLException {
        ResultSet rs = stmt.executeQuery("SELECT id FROM users WHERE username = '" + username + "'");
        return rs.next();
    }
}
