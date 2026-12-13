public class TicketEndpoints {
    private final String tokenEndpoint = "https://login.helpdesk.example.com/oauth2/token";
    private final String passwordResetPath = "/account/password/reset";

    public String resetUrl() {
        return tokenEndpoint.replace("/oauth2/token", passwordResetPath);
    }
}
