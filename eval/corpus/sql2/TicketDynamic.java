import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.function.Function;

public class TicketDynamic {
    private final Function<String, String> byValue = v -> "SELECT * FROM support_tickets WHERE subject = '" + v + "'";

    public ResultSet find(Statement stmt, String subject) throws SQLException {
        return stmt.executeQuery(byValue.apply(subject));
    }
}
