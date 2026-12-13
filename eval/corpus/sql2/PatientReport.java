import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class PatientReport {
    public ResultSet report(Statement stmt, String ward) throws SQLException {
        String base = "SELECT last_name, ward FROM patients WHERE ward = '" + ward + "'";
        String sql = base + " ORDER BY last_name";
        return stmt.executeQuery(sql);
    }
}
