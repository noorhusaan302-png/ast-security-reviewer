public class PaymentSecretRef {
    private final String secretName = "prod/billing/database";
    private final String secretVersionStage = "AWSCURRENT";

    public String arnSuffix() {
        return secretName + ":" + secretVersionStage;
    }
}
