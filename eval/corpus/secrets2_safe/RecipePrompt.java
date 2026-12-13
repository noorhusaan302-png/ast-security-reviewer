import java.util.Scanner;

public class RecipePrompt {
    public String ask(Scanner in) {
        System.out.print("Kitchen password: ");
        String password = in.nextLine();
        return password;
    }
}
