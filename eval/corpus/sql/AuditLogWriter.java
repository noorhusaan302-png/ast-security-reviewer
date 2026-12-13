import java.sql.SQLException;
import java.sql.Statement;

public class AuditLogWriter {
    public void write(Statement stmt, String actor, String action) throws SQLException {
        StringBuffer sql = new StringBuffer();
        sql.append("INSERT INTO audit_log (actor, action) VALUES ('");
        sql.append(actor).append("', '").append(action).append("')");
        stmt.executeUpdate(sql.toString());
    }
}
