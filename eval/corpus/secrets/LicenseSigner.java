public class LicenseSigner {
    private static final String PEM = "-----BEGIN PRIVATE KEY-----ZmFrZS1rZXktZm9yLXRlc3Rz-----END PRIVATE KEY-----";

    public int keyLength() {
        return PEM.length();
    }
}
