import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;

public class CourseCrypto {
    private final String encryptionKey = "sqrdqrbsh5vwzhrz";

    public SecretKeySpec key() {
        return new SecretKeySpec(encryptionKey.getBytes(StandardCharsets.UTF_8), "AES");
    }
}
