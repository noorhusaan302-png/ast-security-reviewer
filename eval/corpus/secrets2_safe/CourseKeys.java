public class CourseKeys {
    public static final String DB_PASSWORD_KEY = "campus.datasource.password";
    public static final String API_TOKEN_PROPERTY = "campus.api.token";
    public static final String SECRET_ENV_VAR = "CAMPUS_CLIENT_SECRET";

    public String[] all() {
        return new String[] { DB_PASSWORD_KEY, API_TOKEN_PROPERTY, SECRET_ENV_VAR };
    }
}
