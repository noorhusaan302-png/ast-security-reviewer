import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

public class PatientSafeSearch {
    public ResultSet search(Connection conn, String lastName, String wardx) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT * FROM patients WHERE 1 = 1");
        List<String> args = new ArrayList<>();
        if (lastName != null) {
            sql.append(" AND last_name = ?");
            args.add(lastName);
        }
        if (wardx != null) {
            sql.append(" AND ward = ?");
            args.add(wardx);
        }
        PreparedStatement ps = conn.prepareStatement(sql.toString());
        for (int i = 0; i < args.size(); i++) {
            ps.setString(i + 1, args.get(i));
        }
        return ps.executeQuery();
    }
}
