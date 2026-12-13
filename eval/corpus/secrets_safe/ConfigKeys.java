public class ConfigKeys {
    public static final String PASSWORD_KEY = "password";
    public static final String SSL_KEY_PASSWORD_CONFIG = "ssl.key.password";
    public static final String CLIENT_SECRET_PROPERTY = "oauth2.client.secret";

    public String describe() {
        return PASSWORD_KEY + ", " + SSL_KEY_PASSWORD_CONFIG + ", " + CLIENT_SECRET_PROPERTY;
    }
}
