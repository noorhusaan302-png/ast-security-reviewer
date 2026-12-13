public class OAuthConfig {
    private final String clientId = "reporting-dashboard";
    private final String clientSecret = "9b1f3e7a5c2d4086b7a1";

    public String basicCredentials() {
        return clientId + ":" + clientSecret;
    }
}
