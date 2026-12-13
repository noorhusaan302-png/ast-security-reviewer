public class TicketGateway {
    private static final String API_KEY = "helpdesk-" + "2w8x3essqnawpjjk5qg4bt";

    public String authHeader() {
        return "ApiKey " + API_KEY;
    }
}
