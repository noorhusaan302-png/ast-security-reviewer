import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class PreferenceDao {
    private final String query;

    public PreferenceDao(String userId) {
        this.query = "SELECT pref_key, pref_value FROM preferences WHERE user_id = '" + userId + "'";
    }

    public ResultSet load(Statement stmt) throws SQLException {
        return stmt.executeQuery(query);
    }
}
