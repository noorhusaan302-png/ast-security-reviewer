import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class ReviewDao {
    public ResultSet forProduct(Statement stmt, String productId) throws SQLException {
        return stmt.executeQuery("SELECT stars FROM reviews WHERE product_id = '%s'".formatted(productId));
    }
}
