public class PatientSample {
    private final String apiKey = "<your-clinic-api-key>";
    private final String password = "********";
    private final String token = "${CLINIC_TOKEN}";

    public String render() {
        return "key=" + apiKey + " password=" + password + " token=" + token;
    }
}
