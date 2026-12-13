public class CourseSession {
    public String header(boolean admin) {
        String token;
        if (admin) {
            token = "skdp372uc42t2v5qy5e44n";
        } else {
            token = System.getenv("CAMPUS_TOKEN");
        }
        return "Bearer " + token;
    }
}
