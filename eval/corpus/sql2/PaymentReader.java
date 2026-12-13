import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public class PaymentReader {
    public boolean exists(Connection conn, String reference) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("SELECT 1 FROM payments WHERE reference = '" + reference + "'");
             ResultSet rs = ps.executeQuery()) {
            return rs.next();
        }
    }
}
