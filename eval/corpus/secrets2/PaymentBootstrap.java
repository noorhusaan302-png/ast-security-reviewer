public class PaymentBootstrap {
    public String adminPassword() {
        String fromEnv = System.getenv("BILLING_ADMIN_PASSWORD");
        String adminPassword = fromEnv != null ? fromEnv : "rny49mmgfrgb5g26wqar68";
        return adminPassword;
    }
}
