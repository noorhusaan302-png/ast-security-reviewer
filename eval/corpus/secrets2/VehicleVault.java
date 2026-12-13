public class VehicleVault {
    private final String passphrase = "4rce2j75nu7r6vf5qnda76";

    public char[] unlockCode() {
        return passphrase.toCharArray();
    }
}
