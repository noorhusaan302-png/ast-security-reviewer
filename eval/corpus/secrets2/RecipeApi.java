import java.net.URI;
import java.net.http.HttpRequest;

public class RecipeApi {
    private static final String KITCHEN_API_KEY = "uezudkvntjwkweegsjvqps";

    public HttpRequest get(String path) {
        return HttpRequest.newBuilder(URI.create("https://api.kitchen.example.com" + path))
            .header("X-Api-Key", KITCHEN_API_KEY)
            .build();
    }
}
