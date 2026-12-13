import java.util.Base64;

public class VehicleKeys {
    public byte[] masterKey() {
        byte[] secret = Base64.getDecoder().decode("emp2ZHZjNjh1ODlnd2I4ZHZ2ZjRwbQ==");
        return secret;
    }
}
