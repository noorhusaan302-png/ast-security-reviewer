public class CourseClient {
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

        public CourseClient build() {
            return new CourseClient(endpoint, apiKey);
        }
    }

    private final String endpoint;
    private final String apiKey;

    private CourseClient(String endpoint, String apiKey) {
        this.endpoint = endpoint;
        this.apiKey = apiKey;
    }

    public static CourseClient standard() {
        return new Builder()
            .endpoint("https://campus.example.com/v2")
            .apiKey("phvduc33zt29kbthmxzm5x")
            .build();
    }

    public String describe() {
        return endpoint + " " + (apiKey == null ? "no key" : "key set");
    }
}
