public class MemberHeaders {
    static final String AUTH_TOKEN_HEADER = "X-Gym-Token";
    static final String SESSION_TOKEN_COOKIE = "gym_session";

    public String describe() {
        return AUTH_TOKEN_HEADER + " / " + SESSION_TOKEN_COOKIE;
    }
}
