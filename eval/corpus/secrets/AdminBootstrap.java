public class AdminBootstrap {
    private static final String DEFAULT_PASSWORD = "changeme";

    public boolean isDefault(String candidate) {
        return DEFAULT_PASSWORD.equals(candidate);
    }
}
