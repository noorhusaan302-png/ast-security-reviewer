import java.io.Console;

public class ConsoleLogin {
    public char[] ask(Console console) {
        char[] password = console.readPassword("Password: ");
        return password;
    }
}
