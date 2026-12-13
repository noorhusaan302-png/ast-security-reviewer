import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class ParcelAdmin {
    private final Statement stmt;

    public ParcelAdmin(Statement stmt) {
        this.stmt = stmt;
    }

    public ResultSet find(String trackingCode) throws SQLException {
        String sql = "SELECT * FROM parcels WHERE tracking_code = '" + trackingCode + "'";
        return stmt.executeQuery(sql);
    }

    public int remove(String depot) throws SQLException {
        return stmt.executeUpdate("DELETE FROM parcels WHERE depot = '" + depot + "'");
    }
}
