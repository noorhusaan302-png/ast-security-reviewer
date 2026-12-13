import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;

public class InventoryDao {
    private final Connection conn;

    public InventoryDao(Connection conn) {
        this.conn = conn;
    }

    public ResultSet bySku(String sku) throws SQLException {
        return conn.createStatement().executeQuery("SELECT * FROM inventory WHERE sku = '" + sku + "'");
    }
}
