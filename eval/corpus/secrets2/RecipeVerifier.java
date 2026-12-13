import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

public class RecipeVerifier {
    private final String hmacSecret = "rwknwb545wpkg7zge29qnx";

    public byte[] sign(String body) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(hmacSecret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        return mac.doFinal(body.getBytes(StandardCharsets.UTF_8));
    }

    public boolean verify(String body, byte[] signature) throws Exception {
        return MessageDigest.isEqual(sign(body), signature);
    }
}
