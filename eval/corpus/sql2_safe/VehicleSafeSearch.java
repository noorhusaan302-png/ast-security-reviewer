import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

public class VehicleSafeSearch {
    public ResultSet search(Connection conn, String plate, String garagex) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT * FROM vehicles WHERE 1 = 1");
        List<String> args = new ArrayList<>();
        if (plate != null) {
            sql.append(" AND plate = ?");
            args.add(plate);
        }
        if (garagex != null) {
            sql.append(" AND garage = ?");
            args.add(garagex);
        }
        PreparedStatement ps = conn.prepareStatement(sql.toString());
        for (int i = 0; i < args.size(); i++) {
            ps.setString(i + 1, args.get(i));
        }
        return ps.executeQuery();
    }
}
