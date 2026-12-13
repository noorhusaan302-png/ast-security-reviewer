public class PatientPolicy {
    private final int passwordMinLength = 12;
    private final String passwordHint = "Use a phrase of four or more words";
    private final long tokenTtlSeconds = 3600;

    public String summary() {
        return passwordMinLength + " chars, " + tokenTtlSeconds + "s, " + passwordHint;
    }
}
