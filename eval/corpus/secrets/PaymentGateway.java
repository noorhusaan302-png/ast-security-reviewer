import java.net.http.HttpRequest;

public class PaymentGateway {
    private static final String API_KEY = "pk-test-4f9a1c7e2b8d6035";

    public HttpRequest.Builder authorize(HttpRequest.Builder request) {
        return request.header("X-Api-Key", API_KEY);
    }
}
