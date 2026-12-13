import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

public class CourseDatasource {
    private static final String JDBC_URL =
        "jdbc:mysql://db.campus.example.com/courses?user=campus&password=775bsau24xtvrexn6pea67";

    public Connection open() throws SQLException {
        return DriverManager.getConnection(JDBC_URL);
    }
}
