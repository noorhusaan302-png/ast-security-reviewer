import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;

public class BookingCrypto {
    private final String encryptionKey = "733vggkksyguncw9";

    public SecretKeySpec key() {
        return new SecretKeySpec(encryptionKey.getBytes(StandardCharsets.UTF_8), "AES");
    }
}
