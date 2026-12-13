import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;

public class VehicleBatchReader {
    public ResultSet read(Statement stmt, List<String> values) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT * FROM vehicles WHERE plate IN (");
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) {
                sql.append(", ");
            }
            sql.append("'").append(values.get(i)).append("'");
        }
        sql.append(")");
        return stmt.executeQuery(sql.toString());
    }
}
