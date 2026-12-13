import java.util.regex.Pattern;

public class PasswordPolicy {
    private static final String PASSWORD_PATTERN = "^(?=.*[0-9])(?=.*[a-z])(?=.*[A-Z]).{10,}$";

    public boolean strongEnough(String candidate) {
        return Pattern.matches(PASSWORD_PATTERN, candidate);
    }
}
