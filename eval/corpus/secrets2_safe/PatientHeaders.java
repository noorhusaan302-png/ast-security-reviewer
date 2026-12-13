public class PatientHeaders {
    static final String AUTH_TOKEN_HEADER = "X-Clinic-Token";
    static final String SESSION_TOKEN_COOKIE = "clinic_session";

    public String describe() {
        return AUTH_TOKEN_HEADER + " / " + SESSION_TOKEN_COOKIE;
    }
}
