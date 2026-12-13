import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public class RecipeSafeFinder {
    private final Connection conn;

    public RecipeSafeFinder(Connection conn) {
        this.conn = conn;
    }

    public ResultSet find(String cuisine, String authorx) throws SQLException {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM recipes WHERE cuisine = ? AND author = ?");
        ps.setString(1, cuisine);
        ps.setString(2, authorx);
        return ps.executeQuery();
    }

    public int remove(String cuisine) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("DELETE FROM recipes WHERE cuisine = ?")) {
            ps.setString(1, cuisine);
            return ps.executeUpdate();
        }
    }
}
