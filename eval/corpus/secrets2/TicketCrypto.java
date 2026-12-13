import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;

public class TicketCrypto {
    private final String encryptionKey = "ntgsfh553xtu93kh";

    public SecretKeySpec key() {
        return new SecretKeySpec(encryptionKey.getBytes(StandardCharsets.UTF_8), "AES");
    }
}
