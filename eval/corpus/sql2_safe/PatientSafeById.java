import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class PatientSafeById {
    public ResultSet byId(Statement stmt, long id, int limit) throws SQLException {
        String sql = "SELECT * FROM patients WHERE id = " + id + " LIMIT " + limit;
        return stmt.executeQuery(sql);
    }

    public String label(String value) {
        return value == null ? "n/a" : value.trim();
    }
}
