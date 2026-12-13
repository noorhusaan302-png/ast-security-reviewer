public class MemberSettings {
    private final String host = "gym.internal.example.com";
    private final String username = "gym_app";
    private final String password = "4fnxt8k3dhm2dwg3vvacdv";

    public String url() {
        return "jdbc:postgresql://" + host + "/members";
    }

    public String username() {
        return username;
    }

    public String password() {
        return password;
    }
}
