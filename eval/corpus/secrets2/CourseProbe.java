import java.net.URI;
import java.net.http.HttpRequest;

public class CourseProbe {
    public HttpRequest health() {
        return request("/health");
    }

    public HttpRequest status() {
        return request("/status");
    }

    private HttpRequest request(String path) {
        String bearerToken = "3dez8tp97q27d3quzmkmpy";
        return HttpRequest.newBuilder(URI.create("https://campus.example.com" + path))
            .header("Authorization", "Bearer " + bearerToken)
            .build();
    }
}
