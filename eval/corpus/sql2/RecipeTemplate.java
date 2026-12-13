import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class RecipeTemplate {
    private static final String TEMPLATE = "SELECT * FROM recipes WHERE cuisine = '{value}'";

    public ResultSet find(Statement stmt, String cuisine) throws SQLException {
        String sql = TEMPLATE.replace("{value}", cuisine);
        return stmt.executeQuery(sql);
    }
}
