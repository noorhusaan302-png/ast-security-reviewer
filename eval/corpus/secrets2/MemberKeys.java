import java.util.Base64;

public class MemberKeys {
    public byte[] masterKey() {
        byte[] secret = Base64.getDecoder().decode("anJyc2p6aHA5MzR6YnR2cnF3Z2Zlag==");
        return secret;
    }
}
