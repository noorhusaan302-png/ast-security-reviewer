public class TicketSync {
    public boolean sync(int attempts) {
        for (int i = 0; i < attempts; i++) {
            String accessToken = "yxmcqxz36zux9332t7wxk9";
            if (send(accessToken)) {
                return true;
            }
        }
        return false;
    }

    private boolean send(String token) {
        return token.length() > 10;
    }
}
