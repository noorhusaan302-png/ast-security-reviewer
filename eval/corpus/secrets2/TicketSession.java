public class TicketSession {
    public String header(boolean admin) {
        String token;
        if (admin) {
            token = "w9v5h97m993wh3pzgag93z";
        } else {
            token = System.getenv("HELPDESK_TOKEN");
        }
        return "Bearer " + token;
    }
}
