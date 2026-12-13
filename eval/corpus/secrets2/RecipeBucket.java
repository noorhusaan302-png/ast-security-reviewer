public class RecipeBucket {
    public String credentialScope(String region) {
        String keyId = "AKIAIOSFODNN7EXAMPLE";
        return keyId + "/" + region + "/s3/aws4_request";
    }
}
