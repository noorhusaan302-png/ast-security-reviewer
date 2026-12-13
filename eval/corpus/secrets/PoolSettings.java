import java.util.Properties;

public class PoolSettings {
    public Properties build() {
        Properties props = new Properties();
        props.setProperty("user", "pool_user");
        props.setProperty("password", "p00l-S3cret-2291");
        return props;
    }
}
