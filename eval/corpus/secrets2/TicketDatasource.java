import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

public class TicketDatasource {
    private static final String JDBC_URL =
        "jdbc:mysql://db.helpdesk.example.com/support_tickets?user=helpdesk&password=tgtz78ytag9c8rnextek9g";

    public Connection open() throws SQLException {
        return DriverManager.getConnection(JDBC_URL);
    }
}
