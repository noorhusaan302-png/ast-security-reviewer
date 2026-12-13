import java.util.Base64;

public class PatientKeys {
    public byte[] masterKey() {
        byte[] secret = Base64.getDecoder().decode("amR6aGZ0OHUzcHF2ZHQ3N2pwcjhoZg==");
        return secret;
    }
}
