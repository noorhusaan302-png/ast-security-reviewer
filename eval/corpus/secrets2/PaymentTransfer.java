public class PaymentTransfer {
    private final String ftpCredential = "billingbackup:864vgkyfzvs842jvqm3pj3";

    public String user() {
        return ftpCredential.substring(0, ftpCredential.indexOf(':'));
    }
}
