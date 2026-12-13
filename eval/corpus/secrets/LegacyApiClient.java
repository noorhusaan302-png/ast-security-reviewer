import java.net.URI;
import java.net.http.HttpRequest;

public class LegacyApiClient {
    public HttpRequest request() {
        String basicAuth = "Basic YWRtaW46UzNjcjN0UGFzcyE=";
        return HttpRequest.newBuilder(URI.create("https://legacy.example.com/api"))
            .header("Authorization", basicAuth)
            .build();
    }
}
