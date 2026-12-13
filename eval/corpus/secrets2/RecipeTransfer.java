public class RecipeTransfer {
    private final String ftpCredential = "kitchenbackup:mdznn3yzgkxyv2p3zp396r";

    public String user() {
        return ftpCredential.substring(0, ftpCredential.indexOf(':'));
    }
}
