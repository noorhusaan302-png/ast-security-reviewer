import java.util.Scanner;

public class ParcelPrompt {
    public String ask(Scanner in) {
        System.out.print("Courier password: ");
        String password = in.nextLine();
        return password;
    }
}
