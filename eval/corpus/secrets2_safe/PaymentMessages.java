public class PaymentMessages {
    private final String passwordTooShort = "Your billing password needs at least 12 characters";
    private final String tokenInvalidMessage = "This link has expired. Request a new one.";
    private final String secretRotatedNotice = "The billing client secret was rotated today";

    public String[] all() {
        return new String[] { passwordTooShort, tokenInvalidMessage, secretRotatedNotice };
    }
}
