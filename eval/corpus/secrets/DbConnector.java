import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

public class DbConnector {
    public Connection open(String url) throws SQLException {
        String password = "Tr0ub4dor&3xyz";
        return DriverManager.getConnection(url, "app", password);
    }
}
