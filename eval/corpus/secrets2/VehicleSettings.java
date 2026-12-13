public class VehicleSettings {
    private final String host = "fleet.internal.example.com";
    private final String username = "fleet_app";
    private final String password = "4e6skmgw3pppfgcfp94wmc";

    public String url() {
        return "jdbc:postgresql://" + host + "/vehicles";
    }

    public String username() {
        return username;
    }

    public String password() {
        return password;
    }
}
