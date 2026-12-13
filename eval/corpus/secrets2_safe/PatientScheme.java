public class PatientScheme {
    private static final String TOKEN_PREFIX = "Bearer ";
    private final String tokenKind = "refresh";

    public String header(String value) {
        return TOKEN_PREFIX + value + " (" + tokenKind + ")";
    }
}
