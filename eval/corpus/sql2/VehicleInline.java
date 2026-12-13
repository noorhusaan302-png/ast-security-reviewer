import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class VehicleInline {
    public ResultSet find(Statement stmt, String plate) throws SQLException {
        return stmt.executeQuery(new StringBuilder("SELECT * FROM vehicles WHERE plate = '")
            .append(plate)
            .append("'")
            .toString());
    }
}
