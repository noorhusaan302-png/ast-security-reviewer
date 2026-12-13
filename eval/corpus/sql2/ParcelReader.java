import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public class ParcelReader {
    public boolean exists(Connection conn, String trackingCode) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("SELECT 1 FROM parcels WHERE tracking_code = '" + trackingCode + "'");
             ResultSet rs = ps.executeQuery()) {
            return rs.next();
        }
    }
}
