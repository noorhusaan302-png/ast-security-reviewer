public class EnvCredentials {
    public String databasePassword() {
        String password = System.getenv("DB_PASSWORD");
        if (password == null) {
            throw new IllegalStateException("DB_PASSWORD is not set");
        }
        return password;
    }
}
