public class MemberVault {
    private final String passphrase = "6uvdetz95kgajvtquf4tgy";

    public char[] unlockCode() {
        return passphrase.toCharArray();
    }
}
