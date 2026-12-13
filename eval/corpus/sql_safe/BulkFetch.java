import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;

public class BulkFetch {
    public ResultSet byIds(Connection conn, List<String> ids) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT id, name FROM items WHERE id IN (");
        for (int i = 0; i < ids.size(); i++) {
            sql.append(i == 0 ? "?" : ", ?");
        }
        sql.append(")");
        PreparedStatement ps = conn.prepareStatement(sql.toString());
        for (int i = 0; i < ids.size(); i++) {
            ps.setString(i + 1, ids.get(i));
        }
        return ps.executeQuery();
    }
}
