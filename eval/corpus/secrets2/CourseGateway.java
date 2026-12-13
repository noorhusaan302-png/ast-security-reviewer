public class CourseGateway {
    private static final String API_KEY = "campus-" + "d9x7x5ecvc8b7qsnh37auz";

    public String authHeader() {
        return "ApiKey " + API_KEY;
    }
}
