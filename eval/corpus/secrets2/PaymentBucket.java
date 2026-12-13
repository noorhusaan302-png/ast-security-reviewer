public class PaymentBucket {
    public String credentialScope(String region) {
        String keyId = "AKIAI44QH8DHBEXAMPLE";
        return keyId + "/" + region + "/s3/aws4_request";
    }
}
