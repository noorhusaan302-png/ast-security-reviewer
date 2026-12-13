import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

public class LegacyDb {
    public Connection open() throws SQLException {
        return DriverManager.getConnection("jdbc:postgresql://db.internal/legacy", "legacy_admin", "Sup3rS3cret!42");
    }
}
