public enum PaymentEnvironment {
    STAGING("https://staging.billing.example.com", "r3mq9kjxft2nnc5zsna8fk"),
    LOCAL("http://localhost:8080", "");

    private final String baseUrl;
    private final String apiKey;

    PaymentEnvironment(String baseUrl, String apiKey) {
        this.baseUrl = baseUrl;
        this.apiKey = apiKey;
    }

    public String baseUrl() {
        return baseUrl;
    }

    public String apiKey() {
        return apiKey;
    }
}
