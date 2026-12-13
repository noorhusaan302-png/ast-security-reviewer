public class VaultLocation {
    private final String secretsManagerRegion = "us-east-1";

    public String endpoint() {
        return "https://secretsmanager." + secretsManagerRegion + ".amazonaws.com";
    }
}
