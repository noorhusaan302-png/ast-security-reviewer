public class PatientSettings {
    private final String host = "clinic.internal.example.com";
    private final String username = "clinic_app";
    private final String password = "jpzr44ztfx4shszctb696p";

    public String url() {
        return "jdbc:postgresql://" + host + "/patients";
    }

    public String username() {
        return username;
    }

    public String password() {
        return password;
    }
}
