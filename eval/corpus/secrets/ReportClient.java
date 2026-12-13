import java.net.URI;
import java.net.http.HttpRequest;

public class ReportClient {
    public HttpRequest request(String url) {
        String authToken = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJyZXBvcnRzIn0.c2lnbmF0dXJlLXBsYWNlaG9sZGVy";
        return HttpRequest.newBuilder(URI.create(url)).header("Authorization", "Bearer " + authToken).build();
    }
}
