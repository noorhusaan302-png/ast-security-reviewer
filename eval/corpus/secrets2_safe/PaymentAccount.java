public class PaymentAccount {
    private final String username;
    private final String password;

    public PaymentAccount(String username, String password) {
        this.username = username;
        this.password = password;
    }

    public String basic() {
        return username + ":" + password;
    }
}
