public class ParcelTransfer {
    private final String ftpCredential = "courierbackup:gsvr24jv999jqmam6wzrnr";

    public String user() {
        return ftpCredential.substring(0, ftpCredential.indexOf(':'));
    }
}
