import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public class VehicleSortedReader {
    public ResultSet read(Connection conn, String garage, String sortBy) throws SQLException {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM vehicles WHERE garage = ? ORDER BY " + sortBy);
        ps.setString(1, garage);
        return ps.executeQuery();
    }
}
