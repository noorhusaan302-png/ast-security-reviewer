import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

public class BookingDatasource {
    private static final String JDBC_URL =
        "jdbc:mysql://db.hotel.example.com/bookings?user=hotel&password=ywhgeaaqphefuhh9pya9fk";

    public Connection open() throws SQLException {
        return DriverManager.getConnection(JDBC_URL);
    }
}
