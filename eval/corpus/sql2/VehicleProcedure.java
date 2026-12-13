import java.sql.CallableStatement;
import java.sql.Connection;
import java.sql.SQLException;

public class VehicleProcedure {
    public boolean archive(Connection conn, String plate) throws SQLException {
        CallableStatement call = conn.prepareCall("{call archive_vehicles('" + plate + "')}");
        return call.execute();
    }
}
