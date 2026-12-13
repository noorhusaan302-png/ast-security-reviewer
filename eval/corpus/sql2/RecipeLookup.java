import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class RecipeLookup {
    public ResultSet lookup(Statement stmt, String cuisine) throws SQLException {
        return stmt.executeQuery("SELECT * FROM recipes WHERE cuisine = " + quote(cuisine));
    }

    private static String quote(String value) {
        return "'" + value + "'";
    }
}
