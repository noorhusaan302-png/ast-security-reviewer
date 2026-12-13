import java.net.URI;
import java.net.http.HttpRequest;

public class ParcelApi {
    private static final String COURIER_API_KEY = "m4xzrq54ns4syevnn6a7uy";

    public HttpRequest get(String path) {
        return HttpRequest.newBuilder(URI.create("https://api.courier.example.com" + path))
            .header("X-Api-Key", COURIER_API_KEY)
            .build();
    }
}
