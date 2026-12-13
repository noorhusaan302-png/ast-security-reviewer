import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class RecipeGateway {
    public ResultSet byValue(Statement stmt, String cuisine) throws SQLException {
        return run(stmt, "SELECT * FROM recipes WHERE cuisine = '" + cuisine + "'");
    }

    public ResultSet all(Statement stmt) throws SQLException {
        return run(stmt, "SELECT * FROM recipes");
    }

    private ResultSet run(Statement stmt, String sql) throws SQLException {
        return stmt.executeQuery(sql);
    }
}
