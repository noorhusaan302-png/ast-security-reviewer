public enum ParcelEnvironment {
    STAGING("https://staging.courier.example.com", "esdw8cbyf8rmcgpj4uyfgw"),
    LOCAL("http://localhost:8080", "");

    private final String baseUrl;
    private final String apiKey;

    ParcelEnvironment(String baseUrl, String apiKey) {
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
