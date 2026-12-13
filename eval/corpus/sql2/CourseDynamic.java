import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.function.Function;

public class CourseDynamic {
    private final Function<String, String> byValue = v -> "SELECT * FROM courses WHERE title = '" + v + "'";

    public ResultSet find(Statement stmt, String title) throws SQLException {
        return stmt.executeQuery(byValue.apply(title));
    }
}
