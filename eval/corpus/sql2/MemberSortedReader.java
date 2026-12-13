import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public class MemberSortedReader {
    public ResultSet read(Connection conn, String plan, String sortBy) throws SQLException {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM members WHERE plan = ? ORDER BY " + sortBy);
        ps.setString(1, plan);
        return ps.executeQuery();
    }
}
