import java.net.URI;
import java.net.http.HttpRequest;

public class BookingProbe {
    public HttpRequest health() {
        return request("/health");
    }

    public HttpRequest status() {
        return request("/status");
    }

    private HttpRequest request(String path) {
        String bearerToken = "nb7e5a5y4gcehm8aatjqj5";
        return HttpRequest.newBuilder(URI.create("https://hotel.example.com" + path))
            .header("Authorization", "Bearer " + bearerToken)
            .build();
    }
}
