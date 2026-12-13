import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class PatientSafeTotals {
    private static final String QUERY = "SELECT ward, COUNT(*) FROM patients GROUP BY ward";

    public ResultSet totals(Statement stmt) throws SQLException {
        return stmt.executeQuery(QUERY);
    }
}
