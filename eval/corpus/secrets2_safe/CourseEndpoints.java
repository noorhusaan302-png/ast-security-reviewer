public class CourseEndpoints {
    private final String tokenEndpoint = "https://login.campus.example.com/oauth2/token";
    private final String passwordResetPath = "/account/password/reset";

    public String resetUrl() {
        return tokenEndpoint.replace("/oauth2/token", passwordResetPath);
    }
}
