import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.stream.Collectors;

public class TicketBulk {
    public ResultSet load(Statement stmt, List<String> values) throws SQLException {
        String joined = values.stream().map(v -> "'" + v + "'").collect(Collectors.joining(", "));
        return stmt.executeQuery("SELECT * FROM support_tickets WHERE subject IN (" + joined + ")");
    }
}
