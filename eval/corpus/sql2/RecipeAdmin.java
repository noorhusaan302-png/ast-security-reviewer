import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class RecipeAdmin {
    private final Statement stmt;

    public RecipeAdmin(Statement stmt) {
        this.stmt = stmt;
    }

    public ResultSet find(String cuisine) throws SQLException {
        String sql = "SELECT * FROM recipes WHERE cuisine = '" + cuisine + "'";
        return stmt.executeQuery(sql);
    }

    public int remove(String author) throws SQLException {
        return stmt.executeUpdate("DELETE FROM recipes WHERE author = '" + author + "'");
    }
}
