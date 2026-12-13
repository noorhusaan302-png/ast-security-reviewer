public class TicketClient {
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

        public TicketClient build() {
            return new TicketClient(endpoint, apiKey);
        }
    }

    private final String endpoint;
    private final String apiKey;

    private TicketClient(String endpoint, String apiKey) {
        this.endpoint = endpoint;
        this.apiKey = apiKey;
    }

    public static TicketClient standard() {
        return new Builder()
            .endpoint("https://helpdesk.example.com/v2")
            .apiKey("5526quaamqvpnf5ptw6jp8")
            .build();
    }

    public String describe() {
        return endpoint + " " + (apiKey == null ? "no key" : "key set");
    }
}
