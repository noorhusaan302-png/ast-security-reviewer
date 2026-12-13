import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

public class VehicleDatabase {
    private static final String DB_USER = "fleet";
    private static final String DB_PASS = "e75g7kh5wyzzegx5xphcx9";

    public Connection connect(String url) throws SQLException {
        return DriverManager.getConnection(url, DB_USER, DB_PASS);
    }
}
