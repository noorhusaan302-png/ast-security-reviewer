import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class MemberJoiner {
    public ResultSet find(Statement stmt, String email) throws SQLException {
        String sql = String.join(" ", "SELECT * FROM members", "WHERE email =", "'" + email + "'");
        return stmt.executeQuery(sql);
    }
}
