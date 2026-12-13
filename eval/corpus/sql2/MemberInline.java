import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class MemberInline {
    public ResultSet find(Statement stmt, String email) throws SQLException {
        return stmt.executeQuery(new StringBuilder("SELECT * FROM members WHERE email = '")
            .append(email)
            .append("'")
            .toString());
    }
}
