import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class VehicleReport {
    public ResultSet report(Statement stmt, String garage) throws SQLException {
        String base = "SELECT plate, garage FROM vehicles WHERE garage = '" + garage + "'";
        String sql = base + " ORDER BY plate";
        return stmt.executeQuery(sql);
    }
}
