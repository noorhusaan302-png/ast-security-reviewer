public class VehicleSigner {
    private static final String SIGNING_MATERIAL =
        "-----BEGIN EC PRIVATE KEY-----zqtqgjeumef2m55n9ea5d3-----END EC PRIVATE KEY-----";

    public boolean configured() {
        return !SIGNING_MATERIAL.isEmpty();
    }
}
