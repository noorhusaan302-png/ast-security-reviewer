import java.sql.SQLException;
import java.sql.Statement;

public class HealthCheck {
    public boolean ping(Statement stmt) throws SQLException {
        return stmt.execute("SELECT 1");
    }
}
