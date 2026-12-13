import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class DirectoryDao {
    public ResultSet list(Statement stmt, String department) throws SQLException {
        return stmt.executeQuery(department == null
            ? "SELECT name FROM employees"
            : "SELECT name FROM employees WHERE department = '" + department + "'");
    }
}
