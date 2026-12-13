public class CsrfFilter {
    private final String csrfToken = "_csrf";

    public String hiddenInput(String value) {
        return "<input type=\"hidden\" name=\"" + csrfToken + "\" value=\"" + value + "\">";
    }
}
