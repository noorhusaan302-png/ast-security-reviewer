import java.sql.CallableStatement;
import java.sql.Connection;
import java.sql.SQLException;

public class MemberProcedure {
    public boolean archive(Connection conn, String email) throws SQLException {
        CallableStatement call = conn.prepareCall("{call archive_members('" + email + "')}");
        return call.execute();
    }
}
