public class VehicleEnvSettings {
    public String password() {
        String password = System.getenv("FLEET_DB_PASSWORD");
        return password == null ? "" : password;
    }

    public String apiKey() {
        String apiKey = System.getProperty("fleet.api.key");
        return apiKey;
    }
}
