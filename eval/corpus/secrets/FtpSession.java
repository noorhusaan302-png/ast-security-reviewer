public class FtpSession {
    private final String user;
    private final String password;

    public FtpSession() {
        this.user = "backup";
        this.password = "N1ghtlyBackup#77";
    }

    public String login() {
        return "USER " + user + " PASS " + password;
    }
}
