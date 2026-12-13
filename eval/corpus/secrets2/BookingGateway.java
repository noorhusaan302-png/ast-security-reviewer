public class BookingGateway {
    private static final String API_KEY = "hotel-" + "fa7kbupggervedxfgtsh8d";

    public String authHeader() {
        return "ApiKey " + API_KEY;
    }
}
