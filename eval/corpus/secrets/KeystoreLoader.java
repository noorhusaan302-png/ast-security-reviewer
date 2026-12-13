import java.io.InputStream;
import java.security.KeyStore;

public class KeystoreLoader {
    public KeyStore load(InputStream in) throws Exception {
        char[] password = "keystore-pass-8841".toCharArray();
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(in, password);
        return store;
    }
}
