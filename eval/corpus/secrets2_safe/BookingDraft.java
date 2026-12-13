public class BookingDraft {
    private String apiKey = "";
    private String token = null;

    public void load(String apiKey, String token) {
        this.apiKey = apiKey;
        this.token = token;
    }

    public boolean ready() {
        return !apiKey.isEmpty() && token != null;
    }
}
