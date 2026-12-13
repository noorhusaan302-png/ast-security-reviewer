import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

public class PatientDatabase {
    private static final String DB_USER = "clinic";
    private static final String DB_PASS = "wpfn3my5y4awv5z99mp5xs";

    public Connection connect(String url) throws SQLException {
        return DriverManager.getConnection(url, DB_USER, DB_PASS);
    }
}
