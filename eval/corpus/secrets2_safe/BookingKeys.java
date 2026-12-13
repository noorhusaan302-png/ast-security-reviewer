public class BookingKeys {
    public static final String DB_PASSWORD_KEY = "hotel.datasource.password";
    public static final String API_TOKEN_PROPERTY = "hotel.api.token";
    public static final String SECRET_ENV_VAR = "HOTEL_CLIENT_SECRET";

    public String[] all() {
        return new String[] { DB_PASSWORD_KEY, API_TOKEN_PROPERTY, SECRET_ENV_VAR };
    }
}
