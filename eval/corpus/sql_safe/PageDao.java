import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class PageDao {
    public ResultSet page(Statement stmt, int pageSize, int pageNumber) throws SQLException {
        int offset = pageSize * pageNumber;
        return stmt.executeQuery("SELECT id, title FROM pages ORDER BY id LIMIT " + pageSize + " OFFSET " + offset);
    }
}
