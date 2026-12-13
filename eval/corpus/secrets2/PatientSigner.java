public class PatientSigner {
    private static final String SIGNING_MATERIAL =
        "-----BEGIN EC PRIVATE KEY-----6gbc4mqbh29rrbcc7gsamp-----END EC PRIVATE KEY-----";

    public boolean configured() {
        return !SIGNING_MATERIAL.isEmpty();
    }
}
