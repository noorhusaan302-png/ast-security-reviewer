import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class LoginCheck {
    public boolean valid(Statement stmt, String user, String hash) throws SQLException {
        String query = "SELECT 1 FROM logins WHERE user_name = '" + user + "' AND pw_hash = '" + hash + "'";
        ResultSet rs = stmt.executeQuery(query);
        return rs.next();
    }
}
