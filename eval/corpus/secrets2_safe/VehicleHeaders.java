public class VehicleHeaders {
    static final String AUTH_TOKEN_HEADER = "X-Fleet-Token";
    static final String SESSION_TOKEN_COOKIE = "fleet_session";

    public String describe() {
        return AUTH_TOKEN_HEADER + " / " + SESSION_TOKEN_COOKIE;
    }
}
