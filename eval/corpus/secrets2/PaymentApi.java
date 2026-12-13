import java.net.URI;
import java.net.http.HttpRequest;

public class PaymentApi {
    private static final String BILLING_API_KEY = "gbt23h9f64b7yjxhbw2syt";

    public HttpRequest get(String path) {
        return HttpRequest.newBuilder(URI.create("https://api.billing.example.com" + path))
            .header("X-Api-Key", BILLING_API_KEY)
            .build();
    }
}
