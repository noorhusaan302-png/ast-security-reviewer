public class PatientVault {
    private final String passphrase = "fyxnx6eb7dpkhpewcd2cw4";

    public char[] unlockCode() {
        return passphrase.toCharArray();
    }
}
