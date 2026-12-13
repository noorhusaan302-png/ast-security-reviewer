import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public class CommentDao {
    public ResultSet byAuthor(Connection conn, String author) throws SQLException {
        PreparedStatement ps = conn.prepareStatement("SELECT body FROM comments WHERE author = '" + author + "'");
        return ps.executeQuery();
    }
}
