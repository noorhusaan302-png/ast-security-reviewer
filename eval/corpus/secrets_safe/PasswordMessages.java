public class PasswordMessages {
    private final String passwordEmptyMsg = "Password must not be empty";
    private final String tokenExpiredError = "Your token has expired, please sign in again";

    public String forEmpty() {
        return passwordEmptyMsg;
    }

    public String forExpired() {
        return tokenExpiredError;
    }
}
