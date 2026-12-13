public class VehicleSample {
    private final String apiKey = "<your-fleet-api-key>";
    private final String password = "********";
    private final String token = "${FLEET_TOKEN}";

    public String render() {
        return "key=" + apiKey + " password=" + password + " token=" + token;
    }
}
