public class S3Uploader {
    public String signingIdentity() {
        String id = "AKIAIOSFODNN7EXAMPLE";
        return "AWS4-HMAC-SHA256 Credential=" + id;
    }
}
