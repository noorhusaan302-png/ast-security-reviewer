public class MemberEnvSettings {
    public String password() {
        String password = System.getenv("GYM_DB_PASSWORD");
        return password == null ? "" : password;
    }

    public String apiKey() {
        String apiKey = System.getProperty("gym.api.key");
        return apiKey;
    }
}
