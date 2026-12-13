import java.net.URI;
import java.net.http.HttpRequest;

public class TicketProbe {
    public HttpRequest health() {
        return request("/health");
    }

    public HttpRequest status() {
        return request("/status");
    }

    private HttpRequest request(String path) {
        String bearerToken = "udy95hypd559puhs7a8xhn";
        return HttpRequest.newBuilder(URI.create("https://helpdesk.example.com" + path))
            .header("Authorization", "Bearer " + bearerToken)
            .build();
    }
}
