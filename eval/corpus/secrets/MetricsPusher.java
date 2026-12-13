import java.net.URI;
import java.net.http.HttpRequest;

public class MetricsPusher {
    public HttpRequest push(String body) {
        String apiToken = "mtr-5521-ae90-77cd-1f3b";
        return HttpRequest.newBuilder(URI.create("https://metrics.example.com/push"))
            .header("Authorization", "Token " + apiToken)
            .POST(HttpRequest.BodyPublishers.ofString(body))
            .build();
    }
}
