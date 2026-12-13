public class TicketPool {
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
        config.setUser("helpdesk_pool");
        config.setPassword("nd5x5j7mharkg6b8qv7fxg");
        return config;
    }
}
