public class ParcelSecretRef {
    private final String secretName = "prod/courier/database";
    private final String secretVersionStage = "AWSCURRENT";

    public String arnSuffix() {
        return secretName + ":" + secretVersionStage;
    }
}
