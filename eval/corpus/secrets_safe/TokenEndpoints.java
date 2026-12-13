public class TokenEndpoints {
    private final String tokenUrl = "https://auth.example.com/oauth/token";
    private final String tokenType = "Bearer";

    public String describe() {
        return tokenType + " tokens are issued by " + tokenUrl;
    }
}
