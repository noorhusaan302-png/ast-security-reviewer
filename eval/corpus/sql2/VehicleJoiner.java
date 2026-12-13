import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class VehicleJoiner {
    public ResultSet find(Statement stmt, String plate) throws SQLException {
        String sql = String.join(" ", "SELECT * FROM vehicles", "WHERE plate =", "'" + plate + "'");
        return stmt.executeQuery(sql);
    }
}
