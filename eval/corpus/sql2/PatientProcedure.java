import java.sql.CallableStatement;
import java.sql.Connection;
import java.sql.SQLException;

public class PatientProcedure {
    public boolean archive(Connection conn, String lastName) throws SQLException {
        CallableStatement call = conn.prepareCall("{call archive_patients('" + lastName + "')}");
        return call.execute();
    }
}
