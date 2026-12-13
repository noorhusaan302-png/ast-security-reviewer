public class BookingSession {
    public String header(boolean admin) {
        String token;
        if (admin) {
            token = "ps9m569sjhpjdgtqdda8bp";
        } else {
            token = System.getenv("HOTEL_TOKEN");
        }
        return "Bearer " + token;
    }
}
