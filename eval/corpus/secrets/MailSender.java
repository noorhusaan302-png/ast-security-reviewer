import java.util.Properties;

public class MailSender {
    private String smtpPassword = "mailer-2024-Qx7!";

    public Properties settings() {
        Properties p = new Properties();
        p.setProperty("mail.smtp.user", "notifications");
        p.setProperty("mail.smtp.pass", smtpPassword);
        return p;
    }
}
