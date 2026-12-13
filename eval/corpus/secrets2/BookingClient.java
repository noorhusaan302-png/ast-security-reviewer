public class BookingClient {
    public static final class Builder {
        private String endpoint;
        private String apiKey;

        public Builder endpoint(String endpoint) {
            this.endpoint = endpoint;
            return this;
        }

        public Builder apiKey(String apiKey) {
            this.apiKey = apiKey;
            return this;
        }

        public BookingClient build() {
            return new BookingClient(endpoint, apiKey);
        }
    }

    private final String endpoint;
    private final String apiKey;

    private BookingClient(String endpoint, String apiKey) {
        this.endpoint = endpoint;
        this.apiKey = apiKey;
    }

    public static BookingClient standard() {
        return new Builder()
            .endpoint("https://hotel.example.com/v2")
            .apiKey("6qassxh99heamb98ary2u5")
            .build();
    }

    public String describe() {
        return endpoint + " " + (apiKey == null ? "no key" : "key set");
    }
}
