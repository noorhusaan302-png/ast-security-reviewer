public class TemplateSettings {
    private final String dbPassword = "${DB_PASSWORD}";
    private final String apiToken = "{{ vault.api_token }}";

    public String render() {
        return dbPassword + " " + apiToken;
    }
}
