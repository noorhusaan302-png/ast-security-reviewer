public enum RecipeEnvironment {
    STAGING("https://staging.kitchen.example.com", "mnteukyd7g9jhp2r9whx3a"),
    LOCAL("http://localhost:8080", "");

    private final String baseUrl;
    private final String apiKey;

    RecipeEnvironment(String baseUrl, String apiKey) {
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
