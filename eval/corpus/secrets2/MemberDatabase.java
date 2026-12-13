import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

public class MemberDatabase {
    private static final String DB_USER = "gym";
    private static final String DB_PASS = "4dawdqta4yyntkguacxr6p";

    public Connection connect(String url) throws SQLException {
        return DriverManager.getConnection(url, DB_USER, DB_PASS);
    }
}
