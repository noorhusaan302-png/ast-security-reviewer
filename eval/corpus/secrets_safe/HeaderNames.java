public class HeaderNames {
    static final String TOKEN_HEADER = "X-Auth-Token";
    static final String API_KEY_HEADER = "X-Api-Key";

    public String[] all() {
        return new String[] { TOKEN_HEADER, API_KEY_HEADER };
    }
}
