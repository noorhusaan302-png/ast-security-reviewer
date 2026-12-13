public class PaymentAlgorithms {
    static final String SECRET_KEY_ALGORITHM = "AES";
    static final String PRIVATE_KEY_FORMAT = "PKCS#8";
    private final String tokenSigningAlgorithm = "ES256";

    public String describe() {
        return SECRET_KEY_ALGORITHM + " " + PRIVATE_KEY_FORMAT + " " + tokenSigningAlgorithm;
    }
}
