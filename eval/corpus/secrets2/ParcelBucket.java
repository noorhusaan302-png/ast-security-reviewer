public class ParcelBucket {
    public String credentialScope(String region) {
        String keyId = "ASIAIOSFODNN7EXAMPLE";
        return keyId + "/" + region + "/s3/aws4_request";
    }
}
