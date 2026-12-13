public class CoursePool {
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
        config.setUser("campus_pool");
        config.setPassword("v9733prt8y2qdy686ect5p");
        return config;
    }
}
