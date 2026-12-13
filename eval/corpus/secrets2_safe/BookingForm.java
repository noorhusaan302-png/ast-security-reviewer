public class BookingForm {
    private final String passwordField = "pwd";
    private final String tokenColumn = "reset_token";

    public String selector() {
        return "input[name=" + passwordField + "], td." + tokenColumn;
    }
}
