public class BookingPool {
    public static final class Config {
        private String user;
        private String password;

        public void setUser(String user) {
            this.user = user;
        }

        public void setPassword(String password) {
            this.password = password;
        }

        public boolean complete() {
            return user != null && password != null;
        }
    }

    public Config config() {
        Config config = new Config();
        config.setUser("hotel_pool");
        config.setPassword("qqnrbphg64huy2jnw69dud");
        return config;
    }
}
