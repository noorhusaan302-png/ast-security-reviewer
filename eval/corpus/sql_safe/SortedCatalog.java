import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class SortedCatalog {
    public ResultSet list(Statement stmt, String requestedSort) throws SQLException {
        String column;
        switch (requestedSort == null ? "" : requestedSort) {
            case "price":
                column = "price";
                break;
            case "newest":
                column = "created_at";
                break;
            default:
                column = "name";
        }
        return stmt.executeQuery("SELECT name, price FROM catalog ORDER BY " + column);
    }
}
