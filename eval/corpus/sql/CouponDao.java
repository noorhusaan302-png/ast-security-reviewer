import java.sql.SQLException;
import java.sql.Statement;
import java.text.MessageFormat;

public class CouponDao {
    public int redeem(Statement stmt, String code) throws SQLException {
        String sql = MessageFormat.format("UPDATE coupons SET used = 1 WHERE code = ''{0}''", code);
        return stmt.executeUpdate(sql);
    }
}
