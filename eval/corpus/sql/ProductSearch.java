import java.sql.SQLException;
import java.sql.Statement;

public class ProductSearch {
    public boolean run(Statement stmt, String category) throws SQLException {
        return stmt.execute(String.format("SELECT name, price FROM products WHERE category = '%s'", category));
    }
}
