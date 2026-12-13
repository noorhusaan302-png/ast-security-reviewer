import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

public class ArticleSearch {
    public List<String> titles(Statement stmt, String term) throws SQLException {
        List<String> titles = new ArrayList<>();
        ResultSet rs = stmt.executeQuery("SELECT title FROM articles WHERE title LIKE '%" + term + "%'");
        while (rs.next()) {
            titles.add(rs.getString(1));
        }
        return titles;
    }
}
