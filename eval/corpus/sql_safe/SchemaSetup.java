import java.sql.SQLException;
import java.sql.Statement;

public class SchemaSetup {
    public void createTables(Statement stmt) throws SQLException {
        stmt.executeUpdate("CREATE TABLE IF NOT EXISTS notes ("
            + "id INTEGER PRIMARY KEY, "
            + "body VARCHAR(2000) NOT NULL)");
    }
}
