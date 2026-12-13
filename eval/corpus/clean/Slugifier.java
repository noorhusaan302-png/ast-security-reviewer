import java.util.Locale;

public class Slugifier {
    public String slug(String title) {
        String lower = title.toLowerCase(Locale.ROOT).trim();
        return lower.replaceAll("[^a-z0-9]+", "-").replaceAll("(^-|-$)", "");
    }
}
