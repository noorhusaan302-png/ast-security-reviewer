import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

public class ParcelVerifier {
    private final String hmacSecret = "4jc232b7g787uuddxxmkyf";

    public byte[] sign(String body) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(hmacSecret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        return mac.doFinal(body.getBytes(StandardCharsets.UTF_8));
    }

    public boolean verify(String body, byte[] signature) throws Exception {
        return MessageDigest.isEqual(sign(body), signature);
    }
}
