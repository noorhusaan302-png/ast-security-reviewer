import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public class RecipeReader {
    public boolean exists(Connection conn, String cuisine) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("SELECT 1 FROM recipes WHERE cuisine = '" + cuisine + "'");
             ResultSet rs = ps.executeQuery()) {
            return rs.next();
        }
    }
}
