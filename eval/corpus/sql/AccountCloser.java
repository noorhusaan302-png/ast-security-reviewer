import java.sql.SQLException;
import java.sql.Statement;

public class AccountCloser {
    public int close(Statement stmt, String email) throws SQLException {
        return stmt.executeUpdate("DELETE FROM accounts WHERE email = '" + email + "'");
    }
}
