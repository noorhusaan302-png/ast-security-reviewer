import java.util.Scanner;

public class PaymentPrompt {
    public String ask(Scanner in) {
        System.out.print("Billing password: ");
        String password = in.nextLine();
        return password;
    }
}
