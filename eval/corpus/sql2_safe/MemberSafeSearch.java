import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

public class MemberSafeSearch {
    public ResultSet search(Connection conn, String email, String planx) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT * FROM members WHERE 1 = 1");
        List<String> args = new ArrayList<>();
        if (email != null) {
            sql.append(" AND email = ?");
            args.add(email);
        }
        if (planx != null) {
            sql.append(" AND plan = ?");
            args.add(planx);
        }
        PreparedStatement ps = conn.prepareStatement(sql.toString());
        for (int i = 0; i < args.size(); i++) {
            ps.setString(i + 1, args.get(i));
        }
        return ps.executeQuery();
    }
}
