public class PatientEnvSettings {
    public String password() {
        String password = System.getenv("CLINIC_DB_PASSWORD");
        return password == null ? "" : password;
    }

    public String apiKey() {
        String apiKey = System.getProperty("clinic.api.key");
        return apiKey;
    }
}
