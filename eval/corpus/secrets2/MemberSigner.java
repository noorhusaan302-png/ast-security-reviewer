public class MemberSigner {
    private static final String SIGNING_MATERIAL =
        "-----BEGIN EC PRIVATE KEY-----6ewfa4f9j8kf4ac64m6qk7-----END EC PRIVATE KEY-----";

    public boolean configured() {
        return !SIGNING_MATERIAL.isEmpty();
    }
}
