import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public class PatientSortedReader {
    public ResultSet read(Connection conn, String ward, String sortBy) throws SQLException {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM patients WHERE ward = ? ORDER BY " + sortBy);
        ps.setString(1, ward);
        return ps.executeQuery();
    }
}
