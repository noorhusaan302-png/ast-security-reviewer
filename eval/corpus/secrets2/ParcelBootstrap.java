public class ParcelBootstrap {
    public String adminPassword() {
        String fromEnv = System.getenv("COURIER_ADMIN_PASSWORD");
        String adminPassword = fromEnv != null ? fromEnv : "8nz3zwys42ccrgfngruek6";
        return adminPassword;
    }
}
