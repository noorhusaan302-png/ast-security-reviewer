public class MemberSample {
    private final String apiKey = "<your-gym-api-key>";
    private final String password = "********";
    private final String token = "${GYM_TOKEN}";

    public String render() {
        return "key=" + apiKey + " password=" + password + " token=" + token;
    }
}
