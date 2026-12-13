import java.sql.SQLException;
import java.sql.Statement;

public class RecipePurge {
    public long purge(Statement stmt, String author) throws SQLException {
        return stmt.executeLargeUpdate("DELETE FROM recipes WHERE author = '" + author + "'");
    }

    public String label(String value) {
        return value == null ? "n/a" : value.trim();
    }
}
