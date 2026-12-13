public class TicketKeys {
    public static final String DB_PASSWORD_KEY = "helpdesk.datasource.password";
    public static final String API_TOKEN_PROPERTY = "helpdesk.api.token";
    public static final String SECRET_ENV_VAR = "HELPDESK_CLIENT_SECRET";

    public String[] all() {
        return new String[] { DB_PASSWORD_KEY, API_TOKEN_PROPERTY, SECRET_ENV_VAR };
    }
}
