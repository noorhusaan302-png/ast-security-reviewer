import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class RecipeSearch {
    public ResultSet search(Statement stmt, String cuisine, String authorx) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT * FROM recipes WHERE 1 = 1");
        if (cuisine != null && !cuisine.isEmpty()) {
            sql.append(" AND cuisine = '").append(cuisine).append("'");
        }
        if (authorx != null && !authorx.isEmpty()) {
            sql.append(" AND author = '").append(authorx).append("'");
        }
        sql.append(" ORDER BY id");
        return stmt.executeQuery(sql.toString());
    }
}
