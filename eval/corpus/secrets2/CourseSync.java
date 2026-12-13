public class CourseSync {
    public boolean sync(int attempts) {
        for (int i = 0; i < attempts; i++) {
            String accessToken = "bzee8rrm6nn8xzr2a2d5em";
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
