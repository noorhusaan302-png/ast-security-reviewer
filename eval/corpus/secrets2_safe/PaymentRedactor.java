public class PaymentRedactor {
    private static final String PASSWORD_REGEX = "(?i)password=[^&\\s]+";
    private static final String TOKEN_PATTERN = "Bearer\\s+[A-Za-z0-9._-]+";

    public String redact(String line) {
        return line.replaceAll(PASSWORD_REGEX, "password=***").replaceAll(TOKEN_PATTERN, "Bearer ***");
    }
}
