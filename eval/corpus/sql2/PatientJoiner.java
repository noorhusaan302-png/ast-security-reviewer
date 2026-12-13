import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class PatientJoiner {
    public ResultSet find(Statement stmt, String lastName) throws SQLException {
        String sql = String.join(" ", "SELECT * FROM patients", "WHERE last_name =", "'" + lastName + "'");
        return stmt.executeQuery(sql);
    }
}
