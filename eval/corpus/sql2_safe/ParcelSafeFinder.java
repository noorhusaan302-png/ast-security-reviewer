import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public class ParcelSafeFinder {
    private final Connection conn;

    public ParcelSafeFinder(Connection conn) {
        this.conn = conn;
    }

    public ResultSet find(String trackingCode, String depotx) throws SQLException {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM parcels WHERE tracking_code = ? AND depot = ?");
        ps.setString(1, trackingCode);
        ps.setString(2, depotx);
        return ps.executeQuery();
    }

    public int remove(String trackingCode) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("DELETE FROM parcels WHERE tracking_code = ?")) {
            ps.setString(1, trackingCode);
            return ps.executeUpdate();
        }
    }
}
