public class RecipeSecretRef {
    private final String secretName = "prod/kitchen/database";
    private final String secretVersionStage = "AWSCURRENT";

    public String arnSuffix() {
        return secretName + ":" + secretVersionStage;
    }
}
