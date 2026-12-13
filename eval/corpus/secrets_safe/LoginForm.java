public class LoginForm {
    private String username = "";
    private String password = "";

    public void fill(String username, String password) {
        this.username = username;
        this.password = password;
    }

    public boolean complete() {
        return !username.isEmpty() && !password.isEmpty();
    }
}
