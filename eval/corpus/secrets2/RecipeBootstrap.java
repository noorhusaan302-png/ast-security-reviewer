public class RecipeBootstrap {
    public String adminPassword() {
        String fromEnv = System.getenv("KITCHEN_ADMIN_PASSWORD");
        String adminPassword = fromEnv != null ? fromEnv : "4pmj8f2qhcrvhgh7z33s68";
        return adminPassword;
    }
}
