import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

public class FileCredentials {
    public String apiKey(InputStream config) throws IOException {
        Properties props = new Properties();
        props.load(config);
        String apiKey = props.getProperty("service.api.key");
        return apiKey;
    }
}
