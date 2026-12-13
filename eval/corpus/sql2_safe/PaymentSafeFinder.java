import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public class PaymentSafeFinder {
    private final Connection conn;

    public PaymentSafeFinder(Connection conn) {
        this.conn = conn;
    }

    public ResultSet find(String reference, String currencyx) throws SQLException {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM payments WHERE reference = ? AND currency = ?");
        ps.setString(1, reference);
        ps.setString(2, currencyx);
        return ps.executeQuery();
    }

    public int remove(String reference) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("DELETE FROM payments WHERE reference = ?")) {
            ps.setString(1, reference);
            return ps.executeUpdate();
        }
    }
}
