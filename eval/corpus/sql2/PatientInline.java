import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class PatientInline {
    public ResultSet find(Statement stmt, String lastName) throws SQLException {
        return stmt.executeQuery(new StringBuilder("SELECT * FROM patients WHERE last_name = '")
            .append(lastName)
            .append("'")
            .toString());
    }
}
