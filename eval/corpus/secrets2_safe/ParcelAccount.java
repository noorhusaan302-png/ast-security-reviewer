public class ParcelAccount {
    private final String username;
    private final String password;

    public ParcelAccount(String username, String password) {
        this.username = username;
        this.password = password;
    }

    public String basic() {
        return username + ":" + password;
    }
}
