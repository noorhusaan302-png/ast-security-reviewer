import com.github.javaparser.StaticJavaParser;
import com.reviewer.model.Finding;
import com.reviewer.visitors.HardcodedSecretVisitor;
import com.reviewer.visitors.SqlInjectionVisitor;
import java.nio.file.Path;
import java.util.ArrayList;

public class BatchScan {
    public static void main(String[] args) {
        for (String file : args) {
            try {
                var cu = com.reviewer.engine.SourceParser.parse(Path.of(file));
                var findings = new ArrayList<Finding>();
                cu.accept(new SqlInjectionVisitor(), findings);
                cu.accept(new HardcodedSecretVisitor(), findings);
                for (Finding f : findings) System.out.println("FINDING\t" + file + "\t" + f.lineNumber() + "\t" + f.severity() + "\t" + f.ruleName() + "\t" + f.cwe() + "\t" + f.confidence());
                System.out.println("RESULT\t" + file + "\t" + findings.size());
            } catch (Exception e) {
                System.out.println("ERROR\t" + file + "\t" + e.getClass().getSimpleName() + ": " + String.valueOf(e.getMessage()).replace("\t", " ").replace("\n", " ").replace("\r", " "));
            }
        }
    }
}
